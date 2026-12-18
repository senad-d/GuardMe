import assert from "node:assert/strict";
import { mkdir, mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import { homedir, tmpdir } from "node:os";
import { join, resolve } from "node:path";
import test from "node:test";
import { outsideRoot } from "./support/outside-root.mjs";

import { mergePolicyConfigs, sourcePolicyConfig } from "../src/config/merge-policy.ts";
import { createBuiltInDefaultPolicy, createEmptyPolicyConfig } from "../src/config/schema.ts";
import { mapToolCallToPolicyRequest } from "../src/events/register-guard.ts";
import { classifyShellCommand, commandRuleMatchCandidates, extractExecutableCommandSegments } from "../src/policy/commands.ts";
import { USER_DECISIONS } from "../src/policy/action.ts";
import { commandGlobToRegExp, createPolicyFingerprint, evaluatePolicyRequest, isAgentAutomaticApprovalEligible } from "../src/policy/evaluate.ts";
import { normalizePolicyPath, pathTargetFromNormalizedPath } from "../src/policy/paths.ts";

function policyFrom(localConfig) {
  return mergePolicyConfigs([sourcePolicyConfig("builtin", createEmptyPolicyConfig()), sourcePolicyConfig("local", localConfig)]).config;
}

async function pathRequest(cwd, action, rawPath) {
  const normalized = await normalizePolicyPath(rawPath, { cwd });
  return {
    toolName: action === "read" ? "read" : "write",
    action,
    cwd,
    targets: [pathTargetFromNormalizedPath(normalized)],
  };
}

function shellRequest(cwd, command) {
  const classified = classifyShellCommand(command);
  return {
    request: {
      toolName: "bash",
      action: classified.primaryAction,
      cwd,
      command,
      targets: classified.pathAccesses.map(({ rawPath, action }) => ({ kind: "path", raw: rawPath, action })),
      riskHint: classified.risk,
    },
    classified,
  };
}

test("agent automatic approval eligibility rejects synthetic deny and protection decisions", () => {
  const eligibleDecision = {
    outcome: "needs-user-decision",
    action: "delete",
    risk: "dangerous",
    reason: "Synthetic coachable decision.",
    matchedRules: [
      {
        category: "dangerousCommands",
        source: { kind: "builtin", label: "synthetic dangerous command" },
        pattern: "rm -rf build",
        actions: ["delete"],
      },
    ],
    fingerprint: "sha256:synthetic",
    prompt: true,
    choices: USER_DECISIONS,
  };

  assert.equal(isAgentAutomaticApprovalEligible(eligibleDecision), true);
  assert.equal(
    isAgentAutomaticApprovalEligible({ ...eligibleDecision, outcome: "deny", block: true, hard: false }),
    false,
  );
  assert.equal(isAgentAutomaticApprovalEligible({ ...eligibleDecision, risk: "hard-denied" }), false);

  for (const category of [
    "denyPaths",
    "zeroAccessPaths",
    "readOnlyPaths",
    "noDeletePaths",
    "denyCommands",
    "protectedCredentialPaths",
    "hardDeny",
  ]) {
    const protectedDecision = {
      ...eligibleDecision,
      matchedRules: [{ category, source: { kind: "builtin", label: "synthetic protection" } }],
    };
    assert.equal(isAgentAutomaticApprovalEligible(protectedDecision), false, category);
  }

  for (const reasonCode of ["hard-denied-command", "path-protected", "outside-project-path"]) {
    assert.equal(isAgentAutomaticApprovalEligible({ ...eligibleDecision, reasonCode }), false, reasonCode);
  }
});

test("command glob matching supports optional trailing arguments", () => {
  const lsFamily = commandGlobToRegExp("ls *");
  assert.equal(lsFamily.test("ls"), true);
  assert.equal(lsFamily.test("ls -lh"), true);
  assert.equal(lsFamily.test("/bin/ls -lh"), false);
  assert.equal(commandGlobToRegExp("sudo *").test("sudo"), true);
  assert.equal(commandGlobToRegExp("ls *").test("eslint ."), false);
  assert.equal(commandGlobToRegExp("rm -rf build").test("rm -rf build"), true);
  assert.equal(commandGlobToRegExp("rm -rf build").test("rm -rf dist"), false);
});

test("hard-denied commands block even when an allow command rule matches", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-command-"));
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [{ pattern: "aws *", reason: "attempted allow" }],
  });
  const { request, classified } = shellRequest(cwd, "aws sts get-caller-identity");

  const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });

  assert.equal(decision.outcome, "deny");
  assert.equal(decision.hard, true);
  assert.equal(decision.risk, "hard-denied");
});

test("zeroAccessPaths readOnlyPaths and noDeletePaths always block protected actions", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-protections-"));
  await mkdir(join(cwd, "docs"), { recursive: true });
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, "secret.txt"), "redacted", "utf8");
  await writeFile(join(cwd, "docs", "guide.md"), "guide", "utf8");

  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowPaths: [
      { pattern: "secret.txt", actions: ["read"] },
      { pattern: "docs/**", actions: ["write"] },
      { pattern: ".git/**", actions: ["delete"] },
    ],
    zeroAccessPaths: [{ pattern: "secret.txt" }],
    readOnlyPaths: [{ pattern: "docs/**" }],
    noDeletePaths: [{ pattern: ".git/**" }],
  });

  const zero = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "secret.txt") });
  const readOnly = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", "docs/guide.md") });
  const noDelete = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "delete", ".git/config") });

  assert.equal(zero.outcome, "deny");
  assert.equal(zero.hard, true);
  assert.equal(readOnly.outcome, "deny");
  assert.equal(readOnly.hard, true);
  assert.equal(noDelete.outcome, "deny");
  assert.equal(noDelete.hard, true);
});

test("built-in noDeletePaths block repository metadata root actions", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-git-root-"));
  await mkdir(join(cwd, ".git"), { recursive: true });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  for (const action of ["delete", "move", "rename"]) {
    const decision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, action, ".git") });
    assert.equal(decision.outcome, "deny", action);
    assert.equal(decision.hard, true, action);
    assert.equal(decision.matchedRules[0]?.category, "noDeletePaths", action);
  }
});

test("credential-like path classifier blocks case variants before default project allow", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-credential-case-"));
  await writeFile(join(cwd, "Secret.TXT"), "redacted", "utf8");
  await mkdir(join(cwd, ".SSH"), { recursive: true });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const secretFile = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "Secret.TXT") });
  const sshDirectory = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "list", ".SSH") });
  const sshGlob = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "list", ".SSH*") });

  assert.equal(secretFile.outcome, "deny");
  assert.equal(secretFile.hard, true);
  assert.equal(secretFile.matchedRules[0]?.source.label, "credential path classifier");
  assert.equal(sshDirectory.outcome, "deny");
  assert.equal(sshDirectory.hard, true);
  assert.equal(sshGlob.outcome, "deny");
  assert.equal(sshGlob.hard, true);
});

test("env example files are editable but destructive actions remain protected by defaults", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-env-example-"));
  await writeFile(join(cwd, ".env.example"), "TEST=example\n", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const writeExample = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", ".env.example") });
  const readExample = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", ".env.example") });
  const deleteExample = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "delete", ".env.example") });
  const readEnv = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", ".env") });

  assert.equal(writeExample.outcome, "allow");
  assert.equal(readExample.outcome, "allow");
  assert.equal(deleteExample.outcome, "deny");
  assert.equal(readEnv.outcome, "deny");
});

test("non-template env variants are credential protected by defaults", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-env-variant-"));
  await writeFile(join(cwd, ".env.local"), "SECRET=redacted\n", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const readLocal = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", ".env.local") });
  const editProduction = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "edit", ".env.production") });

  assert.equal(readLocal.outcome, "deny");
  assert.equal(readLocal.hard, true);
  assert.equal(editProduction.outcome, "deny");
  assert.equal(editProduction.hard, true);
});

test("credential keyword protection uses word boundaries instead of substrings", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-keyword-"));
  await mkdir(join(cwd, "src"), { recursive: true });
  await writeFile(join(cwd, "src", "tokenizer.ts"), "export const x = 1;\n", "utf8");
  await writeFile(join(cwd, "secrets.yaml"), "redacted\n", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const codeRead = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "src/tokenizer.ts") });
  const codeWrite = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", "src/tokenizer.ts") });
  const secretRead = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "secrets.yaml") });

  assert.equal(codeRead.outcome, "allow");
  assert.equal(codeWrite.outcome, "allow");
  assert.equal(secretRead.outcome, "deny");
  assert.equal(secretRead.hard, true);
});

test("default allow list covers common dev commands and denies environment dumps", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-dev-allow-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  for (const command of [
    "pnpm install",
    "yarn test",
    "ls | sort -u",
    "awk '{print $1}' notes.txt",
    "[ -f package.json ] && echo yes",
    "diff a.txt b.txt",
    "tar -czf out.tgz src",
  ]) {
    const { request, classified } = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
    assert.equal(decision.outcome, "allow", command);
  }

  for (const command of ["env", "printenv", "env | grep -i aws", "node -p process.env"]) {
    const { request, classified } = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
    assert.equal(decision.outcome, "deny", command);
    assert.equal(decision.risk, "hard-denied", command);
  }
});

test("read-only path grants outside the project require anchored patterns", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-anchored-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const piAuth = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", join(homedir(), ".pi", "agent", "auth.json")) });
  const otherProjectPi = evaluatePolicyRequest({
    policy,
    request: await pathRequest(cwd, "read", join(homedir(), "guardme-unrelated", ".pi", "agent", "guardme-state.jsonl")),
  });
  const otherProjectGit = evaluatePolicyRequest({
    policy,
    request: await pathRequest(cwd, "read", join(homedir(), "guardme-unrelated", ".git", "config")),
  });
  const globalPolicyRead = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", join(homedir(), ".pi", "agent", "guardme.yaml")) });

  assert.equal(piAuth.outcome, "deny");
  assert.equal(piAuth.hard, true);
  // Reads are open across the system once credential rules pass.
  assert.equal(otherProjectPi.outcome, "allow");
  assert.equal(otherProjectGit.outcome, "allow");
  assert.equal(globalPolicyRead.outcome, "allow");
});

test("credential-printing and file-writing CLI subcommands are gated by defaults", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-cli-gates-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  for (const command of ["gh auth token", "git credential fill", "npm config get //registry.npmjs.org/:_authToken"]) {
    const { request, classified } = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
    assert.equal(decision.outcome, "deny", command);
  }

  for (const command of ["git apply fix.patch", "git config core.hooksPath /tmp/hooks", "npm pkg set scripts.test=vitest"]) {
    const { request, classified } = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
    assert.equal(decision.outcome, "coach", command);
  }

  for (const command of ["gh pr list", "git config user.name", "npm pkg get name"]) {
    const { request, classified } = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
    assert.equal(decision.outcome, "allow", command);
  }
});

test("fingerprints distinguish commands that differ only in secret values", () => {
  const base = { toolName: "bash", action: "shell", cwd: "/tmp/project", targets: [] };
  const first = createPolicyFingerprint({ ...base, command: "deploy --token=AAA" });
  const second = createPolicyFingerprint({ ...base, command: "deploy --token=BBB" });
  const repeat = createPolicyFingerprint({ ...base, command: "deploy --token=AAA" });

  assert.notEqual(first, second);
  assert.equal(first, repeat);
});

test("discovery-synthesized protections are approval-gated while zero-access stays hard", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-discovery-"));
  const denyPolicy = policyFrom({
    ...createEmptyPolicyConfig(),
    denyPaths: [{ pattern: "vault/**", actions: ["read"] }],
  });
  const zeroPolicy = policyFrom({
    ...createEmptyPolicyConfig(),
    zeroAccessPaths: [{ pattern: "vault/**" }],
  });
  const request = {
    toolName: "grep",
    action: "read",
    cwd,
    targets: [
      { kind: "path", raw: "." },
      { kind: "path", raw: "vault/notes.txt", discovery: true },
    ],
  };

  const coached = evaluatePolicyRequest({ policy: denyPolicy, request });
  const prompted = evaluatePolicyRequest({ policy: denyPolicy, request, warnedFingerprints: new Set([coached.fingerprint]) });
  const zero = evaluatePolicyRequest({ policy: zeroPolicy, request });
  const direct = evaluatePolicyRequest({
    policy: denyPolicy,
    request: { ...request, targets: [{ kind: "path", raw: "vault/notes.txt" }] },
  });

  assert.equal(coached.outcome, "coach");
  assert.match(coached.reason, /traverse protected path/);
  assert.equal(prompted.outcome, "needs-user-decision");
  assert.equal(isAgentAutomaticApprovalEligible(prompted), false);
  assert.equal(zero.outcome, "deny");
  assert.equal(zero.hard, true);
  assert.equal(direct.outcome, "deny");
});

const identityCwd = "/mock-project";
const processIdentity = "/proc/self/environ";

function identityRequest(target, overrides = {}) {
  return {
    toolName: "read",
    cwd: identityCwd,
    action: "read",
    targets: [{
      kind: "path",
      raw: "notes.txt",
      absolutePath: identityCwd + "/notes.txt",
      canonicalPath: identityCwd + "/notes.txt",
      ...target,
    }],
    ...overrides,
  };
}

function decisionFlags({ outcome, hard, block, risk }) {
  return { outcome, hard, block, risk };
}

const hardBlock = { outcome: "deny", hard: true, block: true, risk: "hard-denied" };

test("path identity: requested and checked names can deny, but only the checked name grants", () => {
  const requested = identityCwd + "/requested.txt";
  const checked = "/mock-peer/checked.txt";
  const request = identityRequest({ raw: "requested.txt", absolutePath: requested, canonicalPath: checked }, {
    toolName: "write", action: "write",
  });
  const allow = (pattern) => [{ pattern, actions: ["write"] }];
  const decide = (rules) => evaluatePolicyRequest({ policy: policyFrom({ ...createEmptyPolicyConfig(), ...rules }), request });

  for (const pattern of ["requested.txt", requested, checked]) {
    const denied = decide({ allowPaths: allow(checked), denyPaths: allow(pattern) });
    assert.deepEqual([denied.outcome, denied.matchedRules[0]?.category], ["deny", "denyPaths"], pattern);
  }
  assert.equal(decide({ allowPaths: allow(checked) }).outcome, "allow");
  assert.equal(decide({ allowPaths: allow(requested) }).outcome, "deny", "a request name is not proof of the object's location");
});

test("path identity: every synthetic process name and identity field hard-blocks reads", () => {
  const policy = policyFrom(createEmptyPolicyConfig());
  const identities = [
    "/proc/314159/environ", processIdentity, "/proc/thread-self/environ", "/proc/314159/task/271828/environ", "/proc/self/task/271828/environ",
  ];
  const cases = identities.flatMap((identity) => ["raw", "absolutePath", "canonicalPath"].map((field) => ({ identity, field })));
  const decisions = cases.map(({ identity, field }) => {
    const request = identityRequest({ [field]: identity });
    return { field, identity, ...decisionFlags(evaluatePolicyRequest({ policy, request })) };
  });
  assert.deepEqual(decisions, cases.map(({ identity, field }) => ({ field, identity, ...hardBlock })));
});

test("path identity: path and command grants and a warned retry cannot override a process denial", () => {
  const exact = "cat notes.txt";
  const direct = identityRequest({ canonicalPath: processIdentity });
  const shell = identityRequest({ canonicalPath: processIdentity, action: "read" }, { toolName: "bash", action: "shell", command: exact });
  const cases = [
    { request: direct, rules: { allowPaths: [{ pattern: processIdentity, actions: ["read"] }] } },
    { request: direct, rules: { readOnlyPaths: [{ pattern: processIdentity }] } },
    { request: shell, rules: { allowCommands: [{ pattern: exact }] } },
    { request: shell, rules: { allowCommands: [{ pattern: "cat *" }] } },
    { request: shell, rules: { denyCommands: [{ pattern: exact }] } },
  ];
  const results = cases.map(({ request, rules }) => {
    const policy = policyFrom({ ...createEmptyPolicyConfig(), ...rules });
    const first = evaluatePolicyRequest({ policy, request });
    const retry = evaluatePolicyRequest({ policy, request, warnedFingerprints: new Set([createPolicyFingerprint(request)]) });
    return [first, retry].map((decision) => ({
      ...decisionFlags(decision),
      prompt: decision.prompt,
      choices: decision.choices,
      auto: isAgentAutomaticApprovalEligible(decision),
    }));
  });
  const expected = { ...hardBlock, prompt: undefined, choices: undefined, auto: false };
  assert.deepEqual(results, cases.map(() => [expected, expected]));
});

test("path identity: inspection and edit read effects hard-block even with an explicit grant", () => {
  // Model only the policy records consumed before inspection; no script or pseudo-file is opened.
  const cases = [
    { label: "local script", raw: "run.sh", target: {}, request: { toolName: "bash", fingerprintSeed: "local-script-read:run.sh" } },
    { label: "package manifest", raw: "package.json", target: { directoryChange: true }, request: { toolName: "bash", fingerprintSeed: "package-script-read:demo" } },
    { label: "interpreter operand", raw: "input.txt", target: { action: "read" }, request: { toolName: "bash", reasonCode: "script-content-denied" } },
    { label: "edit reconstruction", raw: "notes.txt", target: { exists: true }, request: { toolName: "edit", action: "edit" } },
    { label: "discovered content read", raw: "input.txt", target: { action: "read", discovery: true }, request: { toolName: "grep" } },
  ];
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowPaths: [{ pattern: "/**", actions: ["read", "edit"] }] });
  const results = cases.map(({ label, raw, target, request }) => {
    const absolutePath = identityCwd + "/" + raw;
    const clean = identityRequest({ raw, absolutePath, canonicalPath: absolutePath, ...target }, request);
    const protectedRead = { ...clean, targets: [{ ...clean.targets[0], canonicalPath: processIdentity }] };
    return {
      label,
      clean: evaluatePolicyRequest({ policy, request: clean }).outcome,
      ...decisionFlags(evaluatePolicyRequest({ policy, request: protectedRead })),
    };
  });

  assert.deepEqual(results, cases.map(({ label }) => ({ label, clean: "allow", ...hardBlock })));
});

test("path identity: unattended shell mutations use the checked destination", () => {
  const command = "rm -rf notes.txt";
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "rm *" }] });
  const outcomes = [`${identityCwd}/child`, identityCwd].map((canonicalPath) => {
    const request = identityRequest({ canonicalPath, action: "delete" }, { toolName: "bash", action: "delete", command });
    return evaluatePolicyRequest({ policy, request }).outcome;
  });
  assert.deepEqual(outcomes, ["allow", "coach"], "the project root is not an unattended removal target");
});

test("path identity: classified input reads survive a legacy target without an action", () => {
  const command = "cat < notes.txt > generated.txt";
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: command }] });
  const request = identityRequest({ canonicalPath: processIdentity }, { toolName: "bash", command, action: "write" });
  assert.deepEqual(decisionFlags(evaluatePolicyRequest({ policy, request })), hardBlock);
});

test("path identity: shell content edits block reads without treating mode changes as reads", () => {
  const commands = ["sed -i s/old/new/ notes.txt", "chmod 600 notes.txt"];
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowPaths: [{ pattern: processIdentity, actions: ["edit"] }],
    allowCommands: commands.map((pattern) => ({ pattern })),
  });
  const results = commands.map((command) => {
    const request = identityRequest({ canonicalPath: processIdentity, action: "edit" }, { toolName: "bash", command, action: "edit" });
    return evaluatePolicyRequest({ policy, request });
  });
  assert.deepEqual(decisionFlags(results[0]), hardBlock);
  assert.equal(results[1].outcome, "allow");
});

test("path identity: lexical project flags cannot override a checked outside destination", () => {
  const policy = policyFrom(createEmptyPolicyConfig());
  const request = identityRequest({ canonicalPath: "/mock-peer/notes.txt", isInsideProject: true, projectRelativePath: "notes.txt" }, {
    toolName: "write", action: "write",
  });
  assert.equal(evaluatePolicyRequest({ policy, request }).outcome, "deny");
});

test("path identity: a deny applies when the link's stored destination itself contains a parent step", async () => {
  const root = outsideRoot("guardme-identity-link-destination-");
  const cwd = join(root, "project");
  const parent = join(root, "physical");
  const child = join(parent, "child");
  const checked = join(parent, "notes.txt");
  await mkdir(cwd);
  await mkdir(child, { recursive: true });
  await writeFile(checked, "ordinary project fixture\n");
  await symlink(child, join(cwd, "linked"));
  await symlink("linked/../notes.txt", join(cwd, "alias.txt"));
  const request = await pathRequest(cwd, "read", "alias.txt");
  assert.equal(request.targets[0]?.canonicalPath, checked);

  const policy = policyFrom({ ...createEmptyPolicyConfig(), denyPaths: [{ pattern: checked, actions: ["read"] }] });
  const decision = evaluatePolicyRequest({ policy, request });
  assert.deepEqual([decision.outcome, decision.matchedRules[0]?.category], ["deny", "denyPaths"]);
});

test("path identity: shell path uncertainty is a hard denial even with grants", async () => {
  const cwd = outsideRoot("guardme-identity-shell-uncertain-");
  const command = "printf note > absent/../notes.txt";
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [{ pattern: command }],
    allowPaths: [{ pattern: "**", actions: ["write"] }],
  });

  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
  assert.ok("request" in mapped, JSON.stringify(mapped));
  const decision = evaluatePolicyRequest({ policy, ...mapped });
  assert.deepEqual([decision.outcome, decision.hard, decision.block], ["deny", true, true]);
  assert.match(decision.reason, /could not safely resolve/);
});

test("path identity: Pi writes refuse a different lexical destination but allow a matching new file", async () => {
  const root = outsideRoot("guardme-identity-pi-");
  const cwd = join(root, "project");
  const child = join(cwd, "child");
  await mkdir(child, { recursive: true });
  await symlink(child, join(root, "linked"));
  const policy = policyFrom(createEmptyPolicyConfig());
  const mapWrite = (path) => mapToolCallToPolicyRequest({ toolName: "write", input: { path, content: "note" } }, cwd);

  const raw = "@../linked/../notes.txt";
  const physical = await normalizePolicyPath(raw, { cwd });
  assert.equal(physical.canonicalPath, join(cwd, "notes.txt"));
  assert.equal(physical.isInsideProject, true);
  assert.equal(resolve(cwd, raw.slice(1)), join(root, "notes.txt"));
  const different = await mapWrite(raw);
  assert.match(different.error ?? "", /Pi.*destination/);

  const matching = await mapWrite("@child/../notes.txt");
  assert.ok("request" in matching);
  assert.equal(matching.request.targets[0]?.raw, "@child/../notes.txt");
  assert.equal(matching.request.targets[0]?.exists, false);
  assert.equal(evaluatePolicyRequest({ policy, ...matching }).outcome, "allow");
});

test("path identity: directory changes require the checked and logical destinations to agree", () => {
  const raw = "../linked/../child";
  const plain = "sub/../child";
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "cd *" }] });
  const decide = (operand) => {
    const request = identityRequest({
      raw: operand, absolutePath: `${identityCwd}/${operand}`, canonicalPath: `${identityCwd}/child`, exists: true, directoryChange: true,
    }, { toolName: "bash", action: "list", command: `cd ${operand}` });
    return evaluatePolicyRequest({ policy, request });
  };
  assert.deepEqual(decisionFlags(decide(raw)), hardBlock);
  assert.equal(decide(plain).outcome, "allow");
});

test("path identity: scratch removal review cannot be waived by a different pattern identity", () => {
  const scratch = "/mock-scratch";
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowPaths: [{ pattern: `${scratch}/**`, actions: ["delete"] }],
    allowCommands: [{ pattern: "rm *" }],
  });
  const decide = (raw, canonicalPath) => {
    const request = identityRequest({ raw, absolutePath: raw, canonicalPath, action: "delete" }, {
      toolName: "bash", command: `rm -f ${raw}`, action: "delete", scratchRoots: [scratch],
    });
    return evaluatePolicyRequest({ policy, request }).outcome;
  };
  const scratchPattern = `${scratch}/notes-*.txt`;
  const scratchFile = `${scratch}/notes.txt`;
  assert.equal(decide("/mock-peer/notes-*.txt", scratchPattern), "coach");
  assert.equal(decide(scratchPattern, scratchPattern), "allow");
  assert.equal(decide(scratchFile, scratchFile), "allow");
});

test("path identity: an unmodeled cut input is refused before command grants", async () => {
  const cwd = outsideRoot("guardme-identity-reader-");
  await writeFile(join(cwd, "notes.txt"), "note");
  const command = "cut -c 1 notes.txt";
  const compound = "printf note | command cut -c 1 notes.txt > generated.txt";
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy()),
    sourcePolicyConfig("local", { ...createEmptyPolicyConfig(), allowCommands: [{ pattern: command }, { pattern: compound }] })]).config;
  for (const text of [command, compound, "cat notes.txt"]) {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command: text } }, cwd);
    assert.ok("request" in mapped);
    const decision = evaluatePolicyRequest({ policy, ...mapped });
    if (text.startsWith("cat")) {
      assert.equal(decision.outcome, "allow");
    } else {
      assert.deepEqual(decisionFlags(decision), hardBlock);
      assert.match(decision.reason, /file inputs/);
      const mockRead = { ...mapped.request, targets: [{ kind: "path", raw: "notes.txt", canonicalPath: processIdentity, action: "read" }] };
      const retry = evaluatePolicyRequest({
        policy, request: mockRead, commandClassification: mapped.commandClassification,
        warnedFingerprints: new Set([createPolicyFingerprint(mockRead)]),
      });
      assert.deepEqual(decisionFlags(retry), hardBlock);
    }
  }
});

test("path identity: an exactly allowed cut version query follows ordinary policy", () => {
  const command = "cut --version";
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: command }] });
  const request = { toolName: "bash", cwd: identityCwd, action: "shell", command, targets: [] };
  const protectedRead = { ...request, targets: [{ kind: "path", raw: "notes.txt", canonicalPath: processIdentity, action: "read" }] };
  assert.deepEqual(decisionFlags(evaluatePolicyRequest({ policy, request: protectedRead })), hardBlock);
  assert.equal(evaluatePolicyRequest({ policy, request }).outcome, "allow");
});

test("path identity: unresolved shell read patterns are terminal even on an allowed retry", () => {
  const command = "cat notes-*.txt";
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: command }, { pattern: "cat *" }, { pattern: "ls *" }] });
  const pattern = identityRequest({ raw: "notes-*.txt" }, { toolName: "bash", command });
  const warnedFingerprints = new Set([createPolicyFingerprint(pattern)]);
  const concrete = identityRequest({}, { toolName: "bash", command: "cat notes.txt" });
  const metadata = identityRequest({ raw: "notes-*.txt", action: "list" }, { toolName: "bash", command: "ls notes-*.txt", action: "list" });
  assert.deepEqual(decisionFlags(evaluatePolicyRequest({ policy, request: pattern, warnedFingerprints })), hardBlock);
  assert.equal(evaluatePolicyRequest({ policy, request: concrete }).outcome, "allow");
  assert.equal(evaluatePolicyRequest({ policy, request: metadata }).outcome, "allow");
});

test("path identity: a literal closing bracket in a checked read name follows ordinary policy", () => {
  const raw = "report].txt";
  const path = `${identityCwd}/${raw}`;
  const command = `cat ${raw}`;
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "cat *" }] });
  const request = identityRequest({ raw, absolutePath: path, canonicalPath: path }, { toolName: "bash", command });
  assert.equal(evaluatePolicyRequest({ policy, request }).outcome, "allow");
});

test("path identity: recursive content roots that can include protected process files are terminal", () => {
  const command = "grep -r note scope";
  const defaults = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const explicit = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: command }] });
  const processRoot = processIdentity.slice(0, processIdentity.lastIndexOf("/"));
  const fsRoot = "/";
  const search = (path) => identityRequest({ raw: "scope", recursiveSearch: true, ...path }, { toolName: "bash", command });
  const ordinary = search({ canonicalPath: `${identityCwd}/scope` });
  const status = search({ canonicalPath: `${processRoot}/status` });
  const metadata = identityRequest({ canonicalPath: processRoot, action: "list" }, { toolName: "ls", action: "list" });
  const scopes = [
    { raw: processRoot }, { absolutePath: fsRoot }, { canonicalPath: processRoot },
    { canonicalPath: "/proc/314159/task" }, { canonicalPath: "/proc/314159/task/271828" },
  ];
  for (const policy of [defaults, explicit]) {
    for (const path of scopes) {
      assert.deepEqual(decisionFlags(evaluatePolicyRequest({ policy, request: search(path) })), hardBlock);
    }
    for (const request of [ordinary, status, metadata]) {
      assert.equal(evaluatePolicyRequest({ policy, request }).outcome, "allow");
    }
  }
});

test("denyPaths beat allowPaths", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-deny-allow-"));
  await writeFile(join(cwd, "blocked.txt"), "blocked", "utf8");
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowPaths: [{ pattern: "blocked.txt", actions: ["read"] }],
    denyPaths: [{ pattern: "blocked.txt", actions: ["read"] }],
  });

  const decision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "blocked.txt") });

  assert.equal(decision.outcome, "deny");
  assert.equal(decision.matchedRules[0]?.category, "denyPaths");
});

test("inside-project reads and writes are allowed by default when no deny or protection matches", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-inside-"));
  await writeFile(join(cwd, "README.md"), "readme", "utf8");

  const policy = policyFrom(createEmptyPolicyConfig());
  const readDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "README.md") });
  const writeDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", "src/new.ts") });

  assert.equal(readDecision.outcome, "allow");
  assert.equal(writeDecision.outcome, "allow");
  assert.equal(readDecision.matchedRules[0]?.category, "defaultProjectPolicy");
});

test("outside-project reads are allowed by default and readOnlyPaths still match first", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-eval-outside-read-"));
  const cwd = join(root, "project");
  const outside = join(root, "outside.txt");
  await mkdir(cwd, { recursive: true });
  await writeFile(outside, "outside", "utf8");

  const noAllow = evaluatePolicyRequest({ policy: policyFrom(createEmptyPolicyConfig()), request: await pathRequest(cwd, "read", outside) });
  const allowPolicy = policyFrom({ ...createEmptyPolicyConfig(), readOnlyPaths: [{ pattern: outside, actions: ["read", "list"] }] });
  const allowed = evaluatePolicyRequest({ policy: allowPolicy, request: await pathRequest(cwd, "read", outside) });

  assert.equal(noAllow.outcome, "allow");
  assert.equal(allowed.outcome, "allow");
  assert.equal(allowed.matchedRules[0]?.category, "readOnlyPaths");
});

test("built-in defaults allow the OS temp directory, keep protections inside it, and still deny other outside paths", async () => {
  const cwd = join(outsideRoot("guardme-eval-temp-boundary-"), "project");
  const scratch = await mkdtemp(join(tmpdir(), "guardme-eval-scratch-"));
  await mkdir(cwd, { recursive: true });
  await writeFile(join(cwd, "old.txt"), "old", "utf8");
  await writeFile(join(scratch, "log.txt"), "log", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified });
  };

  for (const command of [
    `echo hi > ${scratch}/probe.log`, `cat ${scratch}/log.txt`, `ls ${scratch}`, `rm ${scratch}/log.txt`, `rm -rf ${scratch}`,
    `mv old.txt ${scratch}/old.txt`, `cp old.txt ${scratch}/`, `mkdir -p ${scratch}/dir`, `tar -czf ${scratch}/a.tgz old.txt`,
    "echo hi > /tmp/guardme-probe.log", "rm /tmp/guardme-probe.log", "mktemp -d",
  ]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
  for (const command of [`cat ${scratch}/.env`, `rm ${scratch}/.env`, `cat ${scratch}/secrets.yaml`]) {
    assert.equal(decide(command).outcome, "deny", command);
  }
  const outsideRead = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "/etc/hosts") });
  const outsideWrite = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", "/etc/guardme-probe") });
  assert.equal(outsideRead.outcome, "allow");
  assert.equal(outsideWrite.outcome, "deny");
  assert.match(outsideWrite.reason, /Outside-project write requires/);
  assert.match(outsideWrite.reason, /Blocked path: '\/etc\/guardme-probe'/);
  assert.equal(decide("mv old.txt /etc/old.txt").outcome, "deny");
});

test("all built-in temp roots allow ordinary paths without widening credentials or neighboring directories", async () => {
  const cwd = outsideRoot("guardme-eval-temp-patterns-");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const roots = ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders/ab/example/T", "/private/var/folders/ab/example/T"];

  for (const root of roots) {
    for (const action of ["read", "list", "write", "edit", "delete", "move", "rename"]) {
      for (const target of [root, `${root}/guardme-scratch/nested/probe.log`]) {
        const allowed = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, action, target) });
        assert.equal(allowed.outcome, "allow", `${action}: ${target}`);
      }
      const neighbor = action === "read" || action === "list" ? [] : [`${root}-neighbor/probe.log`];
      for (const target of [`${root}/.env`, `${root}/guardme-scratch/credentials.json`, ...neighbor]) {
        const denied = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, action, target) });
        assert.equal(denied.outcome, "deny", `${action}: ${target}`);
      }
    }
  }
  for (const target of ["/var/folders/ab/example/C/probe.log", "/var/folders/ab/T/probe.log", "/var/folders/ab/example/extra/T/probe.log"]) {
    const denied = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", target) });
    assert.equal(denied.outcome, "deny", target);
  }
});

test("built-in defaults allow reading Pi skill files and local Pi docs outside the project", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-eval-skill-read-"));
  const cwd = join(root, "project");
  const pluralSkillsRoot = join(root, "other-project", ".pi", "skills");
  const pluralSkillDir = join(pluralSkillsRoot, "example-skill");
  const singularSkillDir = join(root, "legacy-project", ".pi", "skill", "example-skill");
  const pluralSkillPath = join(pluralSkillDir, "SKILL.md");
  const singularSkillPath = join(singularSkillDir, "SKILL.md");
  const piDocsRoot = "/opt/homebrew/lib/node_modules/@earendil-works/pi-coding-agent/docs";
  const piDocsPath = "/opt/homebrew/lib/node_modules/@earendil-works/pi-coding-agent/README.md";
  await mkdir(cwd, { recursive: true });
  await mkdir(pluralSkillDir, { recursive: true });
  await mkdir(singularSkillDir, { recursive: true });
  await writeFile(pluralSkillPath, "# Example skill\n", "utf8");
  await writeFile(singularSkillPath, "# Example skill\n", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const pluralReadDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", pluralSkillPath) });
  const singularReadDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", singularSkillPath) });
  const skillListDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "list", pluralSkillsRoot) });
  const piDocsReadDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", piDocsPath) });
  const piDocsListDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "list", piDocsRoot) });

  assert.equal(pluralReadDecision.outcome, "allow");
  assert.equal(pluralReadDecision.matchedRules[0]?.category, "allowPaths");
  assert.equal(singularReadDecision.outcome, "allow");
  assert.equal(skillListDecision.outcome, "allow");
  assert.equal(piDocsReadDecision.outcome, "allow");
  assert.equal(piDocsReadDecision.matchedRules[0]?.category, "allowPaths");
  assert.equal(piDocsListDecision.outcome, "allow");
});

test("@earendil-works defaults allow all scoped packages across installations without granting unrelated access", async () => {
  const root = outsideRoot("guardme-eval-pi-docs-");
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });
  const defaults = createBuiltInDefaultPolicy();
  const policy = policyFrom(defaults);

  for (const installation of ["sibling/node_modules", ".pi/agent/npm/node_modules", "usr/local/lib/node_modules"]) {
    const packageRoot = join(root, installation, "@earendil-works/pi-coding-agent");
    for (const relativePath of ["README.md", "docs/extensions.md", "examples/extensions/example.ts", "dist/index.js", "../pi-ai/README.md", "../pi-tui/src/index.ts"]) {
      const target = join(packageRoot, relativePath);
      await mkdir(join(target, ".."), { recursive: true });
      await writeFile(target, "example", "utf8");
      const read = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", target) });
      assert.equal(read.outcome, "allow", target);
      for (const action of ["write", "edit", "delete", "move", "rename"]) {
        const mutation = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, action, target) });
        assert.equal(mutation.outcome, "deny", `${action}: ${target}`);
      }
    }
    for (const directory of ["docs", "examples", "..", "../pi-ai", "../pi-tui/src"]) {
      const listed = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "list", join(packageRoot, directory)) });
      assert.equal(listed.outcome, "allow");
    }
    for (const relativePath of ["docs/.env", "examples/credentials.json"]) {
      const denied = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", join(packageRoot, relativePath)) });
      assert.equal(denied.outcome, "deny", relativePath);
    }
    const target = join(packageRoot, "README.md");
    const deniedPolicy = policyFrom({ ...defaults, denyPaths: [...defaults.denyPaths, { pattern: target }] });
    assert.equal(evaluatePolicyRequest({ policy: deniedPolicy, request: await pathRequest(cwd, "read", target) }).outcome, "deny");
  }
});

test("user tool location defaults allow inspection without allowing mutations or credentials", async () => {
  const root = outsideRoot("guardme-eval-user-tools-");
  const cwd = join(root, "project");
  const home = join(root, "home");
  await mkdir(cwd, { recursive: true });
  const defaults = createBuiltInDefaultPolicy();
  const policy = policyFrom({
    ...defaults,
    allowPaths: defaults.allowPaths.map((rule) => ({
      ...rule,
      pattern: rule.pattern.startsWith("~/") ? join(home, rule.pattern.slice(2)) : rule.pattern,
    })),
  });

  for (const directory of [".local/share/fnm", "go/bin", ".cargo/bin", ".local/bin", ".gem"]) {
    const installation = join(home, directory);
    const binary = join(installation, "scanner");
    await mkdir(installation, { recursive: true });
    await writeFile(binary, "example tool", "utf8");
    for (const [action, target] of [["read", binary], ["list", installation]]) {
      const decision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, action, target) });
      assert.equal(decision.outcome, "allow", `${action}: ${directory}`);
      assert.equal(decision.matchedRules[0]?.category, "allowPaths", directory);
    }
    for (const action of ["write", "edit", "delete", "move", "rename"]) {
      const decision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, action, binary) });
      assert.equal(decision.outcome, "deny", `${action}: ${directory}`);
    }
    for (const filename of [".env", "credentials.json", "api-token.txt"]) {
      const decision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", join(installation, filename)) });
      assert.equal(decision.outcome, "deny", `${directory}/${filename}`);
      assert.equal(decision.hard, true, `${directory}/${filename}`);
    }
  }
  const unrelated = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", join(home, "Documents", "note.txt")) });
  assert.equal(unrelated.outcome, "deny");
});

test("security scanner defaults allow bare, version and scan commands without weakening denials", async () => {
  const cwd = outsideRoot("guardme-eval-scanners-");
  const defaults = createBuiltInDefaultPolicy();
  const policy = policyFrom(defaults);
  const scans = [
    ["semgrep", "scan --config auto ."],
    ["osv-scanner", "scan source -r ."],
    ["govulncheck", "./..."],
    ["gosec", "./..."],
    ["bandit", "-r src"],
    ["pip-audit", "-r requirements.txt"],
    ["brakeman", "--path ."],
    ["bundle-audit", "check"],
    ["zizmor", ".github/workflows"],
  ];
  for (const [scanner, args] of scans) {
    for (const command of [scanner, `${scanner} --version`, `${scanner} ${args}`, `/usr/local/bin/${scanner} --version`]) {
      const { request, classified } = shellRequest(cwd, command);
      const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
      assert.equal(decision.outcome, "allow", command);
    }
    for (const suffix of ["&& aws sts get-caller-identity", "&& cat .env", "&& cat ~/.aws/credentials", "> .env"]) {
      const { request, classified } = shellRequest(cwd, `${scanner} --version ${suffix}`);
      assert.equal(evaluatePolicyRequest({ policy, request, commandClassification: classified }).outcome, "deny", `${scanner}: ${suffix}`);
    }
    for (const suffix of ["&& unknown-scanner", "&& rm -rf build/*.txt"]) {
      const { request, classified } = shellRequest(cwd, `${scanner} --version ${suffix}`);
      assert.equal(evaluatePolicyRequest({ policy, request, commandClassification: classified }).outcome, "coach", `${scanner}: ${suffix}`);
    }
    const deniedPolicy = policyFrom({ ...defaults, denyCommands: [...defaults.denyCommands, { pattern: `${scanner} *` }] });
    const { request, classified } = shellRequest(cwd, `${scanner} --version`);
    assert.equal(evaluatePolicyRequest({ policy: deniedPolicy, request, commandClassification: classified }).outcome, "deny", scanner);
  }
});

test("outside-project mutations require explicit allow and no protection", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-eval-outside-write-"));
  const cwd = join(root, "project");
  const outside = join(root, "outside.txt");
  await mkdir(cwd, { recursive: true });
  await writeFile(outside, "outside", "utf8");

  const noAllow = evaluatePolicyRequest({ policy: policyFrom(createEmptyPolicyConfig()), request: await pathRequest(cwd, "write", outside) });
  const allowPolicy = policyFrom({ ...createEmptyPolicyConfig(), allowPaths: [{ pattern: outside, actions: ["write"] }] });
  const allowed = evaluatePolicyRequest({ policy: allowPolicy, request: await pathRequest(cwd, "write", outside) });
  const protectedPolicy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowPaths: [{ pattern: outside, actions: ["write"] }],
    zeroAccessPaths: [{ pattern: outside }],
  });
  const protectedDecision = evaluatePolicyRequest({ policy: protectedPolicy, request: await pathRequest(cwd, "write", outside) });

  assert.equal(noAllow.outcome, "deny");
  assert.equal(allowed.outcome, "allow");
  assert.equal(protectedDecision.outcome, "deny");
  assert.equal(protectedDecision.hard, true);
});

test("inside-project delete defaults coach first and ask on repeated fingerprints", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-delete-repeat-"));
  await writeFile(join(cwd, "old.txt"), "old", "utf8");
  const policy = policyFrom(createEmptyPolicyConfig());
  const { request, classified } = shellRequest(cwd, "rm old.txt");
  const first = evaluatePolicyRequest({ policy, request, commandClassification: classified });
  const fingerprint = createPolicyFingerprint(request);
  const repeated = evaluatePolicyRequest({
    policy,
    request,
    commandClassification: classified,
    warnedFingerprints: new Set([fingerprint]),
  });

  assert.equal(first.outcome, "coach");
  assert.equal(repeated.outcome, "needs-user-decision");
});

test("explicit command allows can approve dangerous commands after hard protections", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-dangerous-allow-"));
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [{ pattern: "rm -rf build", reason: "approved cleanup" }],
    dangerousCommands: [{ pattern: "rm -rf *" }],
  });
  const { request, classified } = shellRequest(cwd, "rm -rf build");

  const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });

  assert.equal(decision.outcome, "allow");
  assert.equal(decision.matchedRules[0]?.category, "allowCommands");
});

test("wildcard command allows approve safe individual segments after path checks", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-segment-allow-"));
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [
      { pattern: "pwd *", reason: "allow pwd" },
      { pattern: "ls *", reason: "allow ls" },
      { pattern: "cat *", reason: "allow cat" },
      { pattern: "find *", reason: "allow find" },
    ],
    dangerousCommands: [{ pattern: "rm -rf *", reason: "dangerous cleanup" }],
  });

  const ls = shellRequest(cwd, "ls -la");
  const pwd = shellRequest(cwd, "pwd");
  const pwdFlag = shellRequest(cwd, "pwd -L");
  const compound = shellRequest(cwd, "pwd && ls -lh");
  const safeRead = shellRequest(cwd, "cat README.md");
  const safeFind = shellRequest(cwd, "find . -name '*.ts'");

  for (const { request, classified } of [ls, pwd, pwdFlag, compound, safeRead, safeFind]) {
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
    assert.equal(decision.outcome, "allow", request.command);
  }
});

test("find -L requires an exact reviewed allow because symlinks can escape the search root", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-find-symlink-"));
  const command = "find -L node_modules/pkg -maxdepth 2 -type f";
  const broadPolicy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "find *" }] });
  const exactPolicy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: command }] });
  const { request, classified } = shellRequest(cwd, command);

  const broadDecision = evaluatePolicyRequest({ policy: broadPolicy, request, commandClassification: classified });
  const exactDecision = evaluatePolicyRequest({ policy: exactPolicy, request, commandClassification: classified });

  assert.equal(broadDecision.outcome, "coach");
  assert.match(broadDecision.reason, /symbolic links|symlink/i);
  assert.doesNotMatch(broadDecision.reason, /\.env/);
  assert.equal(exactDecision.outcome, "allow");
});

test("allowed command families can discard output through /dev/null", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-null-redirection-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const commands = [
    "find specs -maxdepth 1 -type f -name 'spec-review-pi-extension-tasks*.md' -print 2>/dev/null",
    "find .github -maxdepth 3 -type f -print 2>/dev/null",
    "wc -l 2>/dev/null",
  ];

  for (const command of commands) {
    const { request, classified } = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });

    assert.equal(decision.outcome, "allow", command);
  }
});

// A detached server's empty stdin: the live guard tags the redirect target as a read.
test("allowed commands can read stdin from /dev/null", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-null-stdin-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  for (const command of ["npm run dev </dev/null", "nohup npm run dev >/dev/null 2>&1 </dev/null &"]) {
    const { request, classified } = shellRequest(cwd, command);
    const targets = classified.pathAccesses.map((access) => ({ kind: "path", raw: access.rawPath, action: access.action }));
    const decision = evaluatePolicyRequest({ policy, request: { ...request, targets }, commandClassification: classified });

    assert.equal(decision.outcome, "allow", command);
  }
});

test("compound command allowlists block the first missing or dangerous segment", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-segment-missing-"));
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [
      { pattern: "pwd *", reason: "allow pwd" },
      { pattern: "ls *", reason: "allow ls" },
    ],
    dangerousCommands: [{ pattern: "rm -rf *", reason: "dangerous cleanup" }],
  });

  const missing = shellRequest(cwd, "pwd && unknown-tool");
  const missingDecision = evaluatePolicyRequest({ policy, request: missing.request, commandClassification: missing.classified });
  assert.equal(missingDecision.outcome, "coach");
  assert.equal(missingDecision.reasonCode, "policy-missing-command");
  assert.match(missingDecision.reason, /unknown-tool/);

  const dangerous = shellRequest(cwd, "pwd && ls -lh && rm -rf build");
  const dangerousDecision = evaluatePolicyRequest({ policy, request: dangerous.request, commandClassification: dangerous.classified });
  assert.equal(dangerousDecision.outcome, "coach");
  assert.equal(dangerousDecision.reasonCode, "dangerous-command");
  assert.match(dangerousDecision.reason, /rm -rf build/);
});

test("wildcard command allows do not bypass protected paths or dangerous command forms", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-segment-protect-"));
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [
      { pattern: "cat *", reason: "allow cat" },
      { pattern: "find *", reason: "allow find" },
      { pattern: "echo *", reason: "allow echo" },
    ],
    allowPaths: [{ pattern: "/dev/null", actions: ["write"] }],
    dangerousCommands: [{ pattern: "rm -rf *", reason: "dangerous cleanup" }],
  });

  const envRead = shellRequest(cwd, "cat .env");
  const passwdRead = shellRequest(cwd, "cat ~/.aws/credentials");
  const findDelete = shellRequest(cwd, "find . -delete");
  const redirectedFindDelete = shellRequest(cwd, "find . -delete 2>/dev/null");
  const cloud = shellRequest(cwd, "aws sts get-caller-identity");
  const substitution = shellRequest(cwd, "echo $(rm -rf build)");

  const envDecision = evaluatePolicyRequest({ policy, request: envRead.request, commandClassification: envRead.classified });
  const passwdDecision = evaluatePolicyRequest({ policy, request: passwdRead.request, commandClassification: passwdRead.classified });
  const findDecision = evaluatePolicyRequest({ policy, request: findDelete.request, commandClassification: findDelete.classified });
  const redirectedFindDecision = evaluatePolicyRequest({
    policy,
    request: redirectedFindDelete.request,
    commandClassification: redirectedFindDelete.classified,
  });
  const cloudDecision = evaluatePolicyRequest({ policy, request: cloud.request, commandClassification: cloud.classified });
  const substitutionDecision = evaluatePolicyRequest({ policy, request: substitution.request, commandClassification: substitution.classified });

  assert.equal(envDecision.outcome, "deny");
  assert.equal(envDecision.hard, true);
  assert.equal(passwdDecision.outcome, "deny");
  assert.match(passwdDecision.reason, /Credential-like/);
  assert.equal(findDecision.outcome, "coach");
  assert.match(findDecision.reason, /find -delete|exact allowCommands/);
  assert.equal(redirectedFindDecision.outcome, "coach");
  assert.match(redirectedFindDecision.reason, /find -delete|exact allowCommands/);
  assert.equal(cloudDecision.outcome, "deny");
  assert.equal(cloudDecision.hard, true);
  assert.equal(substitutionDecision.outcome, "coach");
  assert.match(substitutionDecision.reason, /rm -rf build/);
});

test("missing command fingerprints are based on the failed segment", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-segment-fingerprint-"));
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "pwd *" }, { pattern: "ls *" }] });
  const first = shellRequest(cwd, "pwd && unknown-tool");
  const firstDecision = evaluatePolicyRequest({ policy, request: first.request, commandClassification: first.classified });
  assert.equal(firstDecision.outcome, "coach");

  const second = shellRequest(cwd, "ls && unknown-tool");
  const repeated = evaluatePolicyRequest({
    policy,
    request: second.request,
    commandClassification: second.classified,
    warnedFingerprints: new Set([firstDecision.fingerprint]),
  });

  assert.equal(repeated.outcome, "needs-user-decision");
  assert.equal(repeated.fingerprint, firstDecision.fingerprint);
});

test("command allows do not approve outside-project shell path access", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-command-allow-outside-"));
  const policy = policyFrom({
    ...createEmptyPolicyConfig(),
    allowCommands: [{ pattern: "rm -rf build && cp a /etc/passwd", reason: "too broad" }],
    dangerousCommands: [{ pattern: "rm -rf *" }],
  });
  const { request, classified } = shellRequest(cwd, "rm -rf build && cp a /etc/passwd");

  const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });

  assert.equal(decision.outcome, "deny");
  assert.match(decision.reason, /Outside-project .* requires/);
});

test("wildcard command allows still guard compound command segments", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-compound-allow-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const dangerous = shellRequest(cwd, "npm test && find build -delete");
  const outsideRead = shellRequest(cwd, "npm test && echo x > /etc/passwd");
  const dangerousWithOutsideRead = shellRequest(cwd, "find build -delete && echo x > /etc/passwd");
  const genericCompound = shellRequest(cwd, "npm test && echo ok");

  const dangerousDecision = evaluatePolicyRequest({
    policy,
    request: dangerous.request,
    commandClassification: dangerous.classified,
  });
  const outsideReadDecision = evaluatePolicyRequest({
    policy,
    request: outsideRead.request,
    commandClassification: outsideRead.classified,
  });
  const dangerousWithOutsideReadDecision = evaluatePolicyRequest({
    policy,
    request: dangerousWithOutsideRead.request,
    commandClassification: dangerousWithOutsideRead.classified,
  });
  const genericCompoundDecision = evaluatePolicyRequest({
    policy,
    request: genericCompound.request,
    commandClassification: genericCompound.classified,
  });

  assert.equal(dangerousDecision.outcome, "coach");
  assert.equal(dangerousDecision.matchedRules[0]?.category, "dangerousCommands");
  assert.equal(outsideReadDecision.outcome, "deny");
  assert.match(outsideReadDecision.reason, /Outside-project write requires/);
  assert.equal(dangerousWithOutsideReadDecision.outcome, "deny");
  assert.match(dangerousWithOutsideReadDecision.reason, /Outside-project .* requires/);
  assert.equal(genericCompoundDecision.outcome, "allow");
  assert.deepEqual(genericCompoundDecision.matchedRules.map((rule) => rule.pattern), ["npm *", "echo *"]);
});

test("deny command rules match later shell command segments and wrappers", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-compound-deny-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const commands = [
    shellRequest(cwd, "npm test && sudo ls"),
    shellRequest(cwd, "sudo /bin/ls"),
    shellRequest(cwd, "/usr/bin/sudo ls"),
    shellRequest(cwd, "/usr/bin/sudoedit /etc/hosts"),
    shellRequest(cwd, "env -- /usr/bin/sudo ls"),
    shellRequest(cwd, "command /usr/bin/sudo ls"),
    shellRequest(cwd, "xargs sudo ls"),
    shellRequest(cwd, "env -- sudo ls"),
    shellRequest(cwd, "command sudo ls"),
  ];

  for (const { request, classified } of commands) {
    const decision = evaluatePolicyRequest({ policy, request, commandClassification: classified });

    assert.equal(decision.outcome, "deny", request.command);
    assert.equal(decision.matchedRules[0]?.category, "denyCommands", request.command);
    assert.match(decision.reason, /Privilege escalation/, request.command);
  }

  const worldWritable = shellRequest(cwd, "chmod 777 /tmp/file");
  const worldWritableDecision = evaluatePolicyRequest({
    policy,
    request: worldWritable.request,
    commandClassification: worldWritable.classified,
  });
  assert.equal(worldWritableDecision.outcome, "deny");
  assert.equal(worldWritableDecision.matchedRules[0]?.category, "denyCommands");
  assert.match(worldWritableDecision.reason, /World-writable/);

  const harmlessText = shellRequest(cwd, "echo sudo ls");
  const harmlessDecision = evaluatePolicyRequest({
    policy,
    request: harmlessText.request,
    commandClassification: harmlessText.classified,
  });
  assert.equal(harmlessDecision.outcome, "allow");
  assert.equal(harmlessDecision.matchedRules[0]?.category, "allowCommands");
  assert.equal(harmlessDecision.matchedRules[0]?.pattern, "echo *");
});

test("generic shell commands default-deny as policy-missing and prompt on repeat", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-policy-missing-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const { request, classified } = shellRequest(cwd, "brave https://example.com");

  const first = evaluatePolicyRequest({ policy, request, commandClassification: classified });
  const repeated = evaluatePolicyRequest({
    policy,
    request,
    commandClassification: classified,
    warnedFingerprints: new Set([createPolicyFingerprint(request)]),
  });

  assert.equal(first.outcome, "coach");
  assert.equal(first.risk, "medium");
  assert.equal(first.reasonCode, "policy-missing-command");
  assert.match(first.reason, /blocks unclassified shell command segments by default/);
  assert.equal(repeated.outcome, "needs-user-decision");
  assert.equal(repeated.reasonCode, "policy-missing-command");
});

test("script-content command requests require exact command allows", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-script-content-exact-"));
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "*", reason: "too broad" }] });
  // Not a built-in harmless segment (echo, set, test, cd, project scripts pass without a rule).
  const { request, classified } = shellRequest(cwd, "make build");

  const decision = evaluatePolicyRequest({
    policy,
    request: { ...request, requiresExactCommandAllow: true, reasonCode: "script-content-denied" },
    commandClassification: classified,
  });

  assert.equal(decision.outcome, "coach");
  assert.equal(decision.reasonCode, "script-content-denied");
});

test("dangerous command evaluation returns coach first and user decision after warning state", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-dangerous-"));
  const policy = policyFrom({ ...createEmptyPolicyConfig(), dangerousCommands: [{ pattern: "rm -rf *" }] });
  const { request, classified } = shellRequest(cwd, "rm -rf build");
  const first = evaluatePolicyRequest({ policy, request, commandClassification: classified });
  const fingerprint = createPolicyFingerprint(request);
  const repeated = evaluatePolicyRequest({
    policy,
    request,
    commandClassification: classified,
    warnedFingerprints: new Set([fingerprint]),
  });

  assert.equal(first.outcome, "coach");
  assert.equal(first.block, true);
  assert.equal(repeated.outcome, "needs-user-decision");
  assert.equal(repeated.prompt, true);
});

test("exact whole-command allows do not cover background or |& compounds", () => {
  const cwd = process.cwd();
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [{ pattern: "git status" }] });

  const single = shellRequest(cwd, "command git status");
  const singleDecision = evaluatePolicyRequest({ policy, request: single.request, commandClassification: single.classified });
  assert.equal(singleDecision.outcome, "allow");

  for (const command of ["command git status & rm -rf build", "command git status |& sh"]) {
    const compound = shellRequest(cwd, command);
    const decision = evaluatePolicyRequest({ policy, request: compound.request, commandClassification: compound.classified });
    assert.notEqual(decision.outcome, "allow", command);
  }
});

test("path allow rules do not match traversal or symlink escapes", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-eval-allow-escape-"));
  const cwd = join(root, "project");
  await mkdir(join(cwd, "docs"), { recursive: true });
  await writeFile(join(root, "secret.txt"), "outside", "utf8");
  await symlink(root, join(cwd, "docs", "link"));
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowPaths: [{ pattern: "docs/**", actions: ["read"] }] });

  const traversal = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "docs/../../secret.txt") });
  assert.equal(traversal.outcome, "deny");

  const symlinked = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "docs/link/secret.txt") });
  assert.equal(symlinked.outcome, "deny");

  const legit = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", "docs/readme.md") });
  assert.equal(legit.outcome, "allow");
});

test("shell-expanded variable paths are not treated as inside-project", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-shellvar-"));

  const shellNormalized = await normalizePolicyPath("$HOME/.bash_history", { cwd, shellExpansion: true });
  assert.equal(shellNormalized.isInsideProject, false);

  const tildeUser = await normalizePolicyPath("~root/.bash_history", { cwd, shellExpansion: true });
  assert.equal(tildeUser.isInsideProject, false);

  const literal = await normalizePolicyPath("$HOME/.bash_history", { cwd });
  assert.equal(literal.isInsideProject, true);

  const policy = policyFrom(createEmptyPolicyConfig());
  const request = {
    toolName: "bash",
    action: "read",
    cwd,
    command: "cat $HOME/.bash_history",
    targets: [pathTargetFromNormalizedPath(shellNormalized)],
  };
  const decision = evaluatePolicyRequest({ policy, request });
  assert.equal(decision.outcome, "deny");
});

test("built-in defaults block direct writes into .git", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-git-write-"));
  await mkdir(join(cwd, ".git"), { recursive: true });
  await writeFile(join(cwd, ".git", "config"), "[core]\n", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;

  const writeDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "write", ".git/config") });
  assert.equal(writeDecision.outcome, "deny");
  assert.equal(writeDecision.hard, true);

  const readDecision = evaluatePolicyRequest({ policy, request: await pathRequest(cwd, "read", ".git/config") });
  assert.equal(readDecision.outcome, "allow");

  const { request, classified } = shellRequest(cwd, "echo x >> .git/config");
  const shellDecision = evaluatePolicyRequest({ policy, request, commandClassification: classified });
  assert.equal(shellDecision.outcome, "deny");
});

test("project-scoped rm and rmdir are allowed by the default policy, everything else still asks or denies", async () => {
  const cwd = join(outsideRoot("guardme-eval-project-delete-"), "project");
  await mkdir(cwd, { recursive: true });
  await mkdir(join(cwd, "build"), { recursive: true });
  await mkdir(join(cwd, "infra"), { recursive: true });
  await writeFile(join(cwd, "old.txt"), "old", "utf8");
  await writeFile(join(cwd, "infra", "main.tf"), "", "utf8");
  await writeFile(join(cwd, ".env"), "TOKEN=x", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified });
  };

  for (const command of ["rm old.txt", "rm -rf build", "rm -r -f build old.txt", "rmdir build", "rm infra/main.tf && rmdir infra", "/bin/rm old.txt", "mv old.txt new.txt", "mv -f old.txt build/", "rm -rf /tmp/x"]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
  for (const command of ["rm -rf .", "rm -rf ./", "rm -rf *", "rm -rf build/*", "rm -rf /etc/x", "rm $F", "rm -rf ~/.aws", "find build -delete", "mv old.txt /etc/old.txt", "mv build/* old.txt"]) {
    assert.notEqual(decide(command).outcome, "allow", command);
  }
  assert.equal(decide("rm .env").outcome, "deny");
  assert.equal(decide("rm -rf .git").outcome, "deny");
});

test("nohup is a prefix wrapper: the wrapped command decides the outcome", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-nohup-"));
  await mkdir(join(cwd, "site"), { recursive: true });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified });
  };

  assert.equal(decide("nohup python3 -m http.server 0 --bind 127.0.0.1 --directory site >/dev/null 2>&1 &").outcome, "allow");
  assert.equal(decide("nohup aws s3 ls").outcome, "deny");
  assert.notEqual(decide("nohup unknown-tool --flag").outcome, "allow");
});

test("shell control-word headers and builtins do not block compound commands, hijack exports and outside cd still do", async () => {
  const cwd = join(outsideRoot("guardme-eval-shell-syntax-"), "project");
  await mkdir(join(cwd, "site"), { recursive: true });
  await writeFile(join(cwd, "old.txt"), "old", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified });
  };

  for (const command of [
    "if [ -f old.txt ]; then echo y; fi", "ls -la; if [ -f docs/testing.md ]; then printf 'x\\n'; fi", "for f in a b; do echo $f; done",
    "while read -r l; do echo $l; done < old.txt", "until false; do echo; done", "case x in a) echo;; esac",
    "head -n $((n+1)) file.txt", "echo $((1+2)) done", "sleep $((RANDOM % 5)); ls",
    "cd site && ls", "export X=1; echo $X", "unset X", "exec node x.js", "wait", "wait 123", "exit 0", "false || true", ":", "type node", "jobs", "disown",
    "for i in 1 2 3; do if [ -f old.txt ]; then break; fi; continue; done", "ls /opt/homebrew/opt/node@24/bin/node", "head -1 /usr/local/bin/pnpm", "cat /usr/bin/env", "ls ~/Library/pnpm/nodejs",
  ]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
  for (const command of ["cd /etc && ls", "cd ../.. && ls", "export PATH=/evil:$PATH", 'export "PATH=/evil"', "export LD_PRELOAD=/evil.so", "exec aws s3 ls", "for f in $(aws s3 ls); do echo; done", "cat /opt/homebrew/etc/secrets.yaml", "echo x > /opt/homebrew/bin/pnpm", "head -n $((n+1)) .env"]) {
    assert.equal(decide(command).outcome, "deny", command);
  }
});

test("npx-launched tools and common toolchains are allowed by default", async () => {
  const cwd = join(outsideRoot("guardme-eval-toolchains-"), "project");
  await mkdir(join(cwd, "bin"), { recursive: true });
  await writeFile(join(cwd, "old.txt"), "old", "utf8");
  await writeFile(join(cwd, "bin", "deploy"), "#!/bin/sh\necho hi\n", "utf8");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified });
  };

  for (const command of [
    "npx serve site -l 5000", "npx vite", "npx playwright test", "vite build", "shellcheck bin/deploy", "bash -n bin/deploy", "shfmt -d bin/deploy",
    "sha256sum old.txt", "md5 old.txt", "base64 old.txt", "java -version", "./gradlew test", "mvn -q test", "dotnet test", "composer install", "bundle exec rake",
    "sqlite3 db.sqlite .tables", "pkill -f http.server", "wget -q http://127.0.0.1:1/", "netstat -an", "ln -s old.txt link.txt", "column -t old.txt", "seq 3",
    "terraform validate", "helm lint chart", "kubectl get pods", "hadolint Dockerfile", "actionlint",
  ]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
  for (const command of ["npx frobnicate", "ssh host ls", "kubectl apply -f x.yaml", "terraform apply", "helm install x ./chart"]) {
    assert.notEqual(decide(command).outcome, "allow", command);
  }
});

test("shell function definitions and trap bodies are classified by what they run", async () => {
  const cwd = join(outsideRoot("guardme-eval-functions-"), "project");
  await mkdir(join(cwd, "infra"), { recursive: true });
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified });
  };

  for (const command of [
    "cleanup() { rm -rf -- infra; }; trap cleanup EXIT; terraform -chdir=infra fmt",
    "cleanup() {\n  rm -rf -- infra\n}\ntrap cleanup EXIT",
    "function cleanup { rm -rf infra; }",
    'trap "kill 0" EXIT',
    "trap - EXIT",
    "trap 'echo done' INT TERM",
  ]) {
    assert.equal(decide(command).outcome, "allow", command);
  }
  for (const command of ["f() { aws s3 ls; }", "trap 'aws s3 ls' EXIT", "function f { sudo ls; }"]) {
    assert.equal(decide(command).outcome, "deny", command);
  }
  assert.notEqual(decide("trap frobnicate EXIT").outcome, "allow");
  assert.notEqual(decide("trap 'frobnicate --now' EXIT").outcome, "allow");
});

// Commands agents run on the container/EC2 image and in Electron and Android
// projects; wrappers stay checked by the command they launch.
test("built-in rules cover lookups, image tools, Electron and Android while wrapped commands stay checked", async () => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-eval-toolchains-"));
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const decide = (command) => {
    const { request, classified } = shellRequest(cwd, command);
    return evaluatePolicyRequest({ policy, request, commandClassification: classified }).outcome;
  };
  for (const command of [
    "command -v mise fnm nvm",
    "command -V node",
    "pgrep -f vite",
    "xvfb-run -a npm test",
    "uvx ruff check .",
    "npx electron-builder --linux",
    "./gradlew assembleDebug",
    "adb devices",
    "npx cap sync android",
    "psql --version",
  ]) {
    assert.equal(decide(command), "allow", command);
  }
  for (const command of ["command cowsay hi", "xvfb-run -a cowsay hi", "uvx --from x cowsay"]) {
    assert.notEqual(decide(command), "allow", command);
  }
});

const boundaryDecisionName = (id, description) => "shell boundaries before code: " + id + " " + description;
const exactCommand = (pattern) => ({ pattern });

function boundaryDecision(command, rules = {}, overrides = {}, classify = classifyShellCommand) {
  const { request } = shellRequest(identityCwd, command);
  return evaluatePolicyRequest({
    policy: policyFrom({ ...createEmptyPolicyConfig(), ...rules }),
    request: { ...request, ...overrides }, commandClassification: classify(command),
  });
}

test(boundaryDecisionName("R14.4", "read and write rules independently constrain repeated and read/write redirects"), () => {
  const command = "< item.txt cat > item.txt <> item.txt >> item.txt";
  const classified = classifyShellCommand(command);
  assert.deepEqual(extractExecutableCommandSegments(command)[0]?.argv, ["cat"]);
  const inventory = classified.pathAccesses.filter(({ rawPath }) => rawPath === "item.txt").map(({ action }) => action);
  assert.deepEqual(inventory, ["read", "write", "read", "write", "write"]);
  const actions = new Set(inventory);
  assert.deepEqual(actions, new Set(["read", "write"]));
  const allowCommands = [exactCommand(command)];
  assert.equal(boundaryDecision(command, { allowCommands }).outcome, "allow");
  for (const action of actions) {
    const reason = "Synthetic " + action + " restriction";
    const denied = boundaryDecision(command, { allowCommands, denyPaths: [{ pattern: "item.txt", actions: [action], reason }] });
    assert.deepEqual([denied.outcome, denied.reason], ["deny", reason]);
  }
});

test(boundaryDecisionName("R12.6", "uncertain, unreadable and closed stdin hard-fail despite exact rules"), () => {
  for (const command of ["sh -s 0<&8", "sh -s 0> out.txt", "sh -s <&-"]) {
    const events = [];
    const actual = classifyShellCommand(command, (...event) => events.push(event));
    assert.deepEqual([actual.inspectionError, actual.hardDenied, events], ["source", true, []], command);
    const decision = boundaryDecision(command, { allowCommands: [exactCommand(command)] });
    assert.deepEqual([decision.outcome, decision.hard], ["deny", true], command);
  }
});

test(boundaryDecisionName("R12.9", "literal stdin body and carrier keep separate deny and review decisions"), () => {
  const command = "sh -s <<< 'echo label'";
  const denied = boundaryDecision(command, {
    allowCommands: [exactCommand(command)],
    denyCommands: [{ pattern: "echo label", reason: "Synthetic body restriction" }],
  });
  assert.deepEqual([denied.outcome, denied.reason], ["deny", "Synthetic body restriction"]);
  const review = boundaryDecision(command, { dangerousCommands: [{ pattern: command, reason: "Synthetic carrier review" }] });
  assert.equal(review.outcome, "coach");
  assert.ok(review.matchedRules.some(({ category }) => category === "dangerousCommands"));
  const incomplete = "sh -s <<< \"'unclosed\"";
  assert.notEqual(boundaryDecision(incomplete, { allowCommands: [exactCommand(incomplete)] }).outcome, "allow");
});

test(boundaryDecisionName("R12.10", "known expanding stdin requires fresh review without literal code observations"), () => {
  const command = 'sh -s <<< "$LABEL"';
  const events = [];
  const classified = classifyShellCommand(command, (...event) => events.push(event));
  assert.deepEqual([classified.inspectionError, classified.review?.mode, events], [undefined, "once", []]);
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [exactCommand(command)] });
  const { request } = shellRequest(identityCwd, command);
  const options = { policy, request, commandClassification: classified };
  const first = evaluatePolicyRequest(options);
  const retry = evaluatePolicyRequest({ ...options, warnedFingerprints: new Set([first.fingerprint]) });
  assert.deepEqual([first.outcome, first.reasonCode, retry.outcome, retry.choices], ["coach", "inspection-review", "needs-user-decision", ["allow-once", "deny-once"]]);
});

test("package defaults after input consent do not waive a separate dangerous command rule", () => {
  const { request } = shellRequest(identityCwd, "label-first; label-review");
  const reason = "Synthetic review required";
  const policy = policyFrom({ ...createEmptyPolicyConfig(), dangerousCommands: [{ pattern: "label-review", reason }] });
  const decision = evaluatePolicyRequest({ policy, request: { ...request, requiresExactCommandAllow: true }, packageDefaultsAfterInputReview: true });
  assert.deepEqual([decision.outcome, decision.risk, decision.reasonCode], ["coach", "dangerous", "dangerous-command"]);
  assert.ok(decision.reason.includes(reason));
  assert.ok(!decision.reason.includes("label-first"));
});

test("package defaults after input consent preserve curl's independent file review", async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-package-output-"));
  t.after(() => rm(cwd, { force: true, recursive: true }));
  const output = "curl --output report.txt https://example.invalid/data";
  const indirect = "curl --config options.txt --output report.txt https://example.invalid/data";
  const decide = async (command, rules = {}) => {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
    assert.ok("request" in mapped);
    const policy = policyFrom({ ...createEmptyPolicyConfig(), ...rules });
    return evaluatePolicyRequest({ ...mapped, policy, request: { ...mapped.request, requiresExactCommandAllow: true }, packageDefaultsAfterInputReview: true });
  };
  assert.equal((await decide(output)).outcome, "allow");
  const needsReview = await decide(indirect, { allowCommands: [{ pattern: "curl *" }] });
  assert.equal(needsReview.outcome, "coach");
  assert.match(needsReview.reason, /curl configuration/);
  assert.equal((await decide(indirect, { allowCommands: [exactCommand(indirect)] })).outcome, "allow");
  const denied = await decide(indirect, { zeroAccessPaths: [{ pattern: "options.txt", actions: ["read"] }], allowCommands: [exactCommand(indirect)] });
  assert.deepEqual([denied.outcome, denied.hard], ["deny", true]);
});

test("prefixed inspected documents can use wildcard rules without sharing exact grants", () => {
  const document = "node <<'JS'\nvoid 0\nJS";
  const prefixed = `LABEL=notes ${document}`;
  const exact = { allowCommands: [exactCommand(document)] };
  const wildcard = { allowCommands: [{ pattern: "node *" }] };
  assert.equal(boundaryDecision(document, exact).outcome, "allow");
  assert.equal(boundaryDecision(prefixed, wildcard).outcome, "allow");
  assert.equal(boundaryDecision(prefixed, exact).outcome, "coach");
  const restriction = { pattern: document, reason: "Synthetic document restriction" };
  const denied = boundaryDecision(prefixed, { ...wildcard, denyCommands: [restriction] });
  assert.deepEqual([denied.outcome, denied.reason], ["deny", restriction.reason]);
  const dangerous = boundaryDecision(prefixed, { ...wildcard, dangerousCommands: [restriction] });
  assert.deepEqual([dangerous.outcome, dangerous.risk], ["coach", "dangerous"]);
  assert.ok(dangerous.reason.includes(restriction.reason));
});

test("inspecting heredoc stdin does not review interpreter startup settings", () => {
  const document = "node <<'JS'\nvoid 0\nJS";
  for (const prefix of ["env NODE_OPTIONS=--no-warnings", "OPENSSL_CONF=./fixtures/inert.cnf", "UNVERIFIED_SETUP=example"]) {
    const startup = `${prefix} ${document}`;
    const events = [];
    const classified = classifyShellCommand(startup, (...event) => events.push(event));
    assert.deepEqual(events, [["stdin", "void 0\n"]], prefix);
    assert.equal(extractExecutableCommandSegments(startup)[0].wildcardOnlyCandidate, undefined, prefix);
    const rules = { allowCommands: [{ pattern: "node *" }, exactCommand(document), exactCommand(startup)] };
    const result = boundaryDecision(startup, rules);
    assert.deepEqual([classified.review?.mode, result.outcome, result.reasonCode], ["once", "coach", "inspection-review"], prefix);
    assert.match(result.reason, /startup/i);
  }
});

test("unresolved home-relative tools stay denied even with command grants", () => {
  const literalPath = "~/$DIR/label-tool report";
  for (const pattern of ["label-tool *", "label-tool report", literalPath]) {
    const decision = boundaryDecision(literalPath, { allowCommands: [{ pattern }] });
    assert.deepEqual([decision.outcome, decision.risk], ["deny", "hard-denied"], pattern);
  }
  assert.equal(boundaryDecision("~/tools*/label-tool report").outcome, "deny");
});

test(boundaryDecisionName("R23.1", "exact denies see both original and boundary-safe effective words before grants"), () => {
  const effective = 'label-tool "two words" end';
  const original = 'label-tool < in.txt "two words" > out.txt end';
  const [segment] = extractExecutableCommandSegments(original);
  assert.deepEqual(segment?.argv, ["label-tool", "two words", "end"]);
  assert.ok(segment.matchCandidates.includes(original));
  assert.ok(segment.matchCandidates.includes(effective));
  assert.ok(commandRuleMatchCandidates(original).includes(effective));
  assert.ok(!segment.allowCandidates.includes(effective), "an input-free deny view is not grant material");
  for (const [pattern, grant] of [[original, effective], [effective, original]]) {
    const result = boundaryDecision(original, {
      denyCommands: [{ pattern, reason: "Synthetic view restriction" }], allowCommands: [exactCommand(grant)],
    });
    assert.deepEqual([result.outcome, result.reason], ["deny", "Synthetic view restriction"]);
  }
});

test(boundaryDecisionName("R23.3", "mapping keeps provenance and applies submitted and expanded denies without rewriting input"), async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-boundary-mapping-"));
  t.after(() => rm(cwd, { force: true, recursive: true }));
  const original = 'label-tool "$PWD/label.txt"';
  const expanded = 'label-tool "' + cwd + '/label.txt"';
  const input = Object.freeze({ command: original });
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input }, cwd);
  assert.deepEqual([mapped?.request?.command, mapped?.request?.originalCommand, input.command], [expanded, original, original]);
  for (const pattern of [original, expanded]) {
    const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [exactCommand(expanded)], denyCommands: [{ pattern, reason: "Synthetic spelling restriction" }] });
    const decision = evaluatePolicyRequest({ policy, ...mapped });
    assert.deepEqual([decision.outcome, decision.reason], ["deny", "Synthetic spelling restriction"], pattern);
  }
});

test(boundaryDecisionName("R23.4", "an exact grant does not fold whitespace, drop empty arguments or reuse a deny-only projection"), () => {
  const grant = 'label-tool "one  two" "" < in.txt';
  const rules = { allowCommands: [exactCommand(grant)] };
  const strict = { requiresExactCommandAllow: true };
  assert.equal(boundaryDecision(grant, rules, strict).outcome, "allow");
  for (const variant of ['label-tool "one two" "" < in.txt', 'label-tool "one  two" < in.txt', 'label-tool "one  two" ""']) {
    assert.notEqual(boundaryDecision(variant, rules, strict).outcome, "allow", variant);
  }
  const withoutInput = { allowCommands: [exactCommand('label-tool "one  two" ""')] };
  assert.notEqual(boundaryDecision(grant, withoutInput, strict).outcome, "allow");
});

test("shell boundaries rework: R23 quoted denies ignore inter-word separators only", () => {
  const pattern = "label-tool 'one  two' ''";
  const reason = "Synthetic quoted command policy";
  for (const command of ["label-tool   'one  two' ''", "label-tool\t'one  two'\t''", "command ./label-tool < in.txt 'one  two' ''"]) {
    const decision = boundaryDecision(command, { denyCommands: [{ pattern, reason }], allowCommands: [exactCommand(command)] });
    assert.deepEqual([decision.outcome, decision.reason], ["deny", reason], command);
  }
  for (const command of ["label-tool 'one two' ''", "label-tool 'one  two'"]) {
    const decision = boundaryDecision(command, { denyCommands: [{ pattern, reason }], allowCommands: [exactCommand(command)] });
    assert.equal(decision.outcome, "allow", command);
  }
  const decision = boundaryDecision("label-tool\t'one two' ''", { allowCommands: [exactCommand(pattern)] }, { requiresExactCommandAllow: true });
  assert.notEqual(decision.outcome, "allow");
});

test("shell boundaries rework: R25 an ambiguous runner source is a mapped hard error before an exact rule", async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-runner-review-"));
  t.after(() => rm(cwd, { force: true, recursive: true }));
  const command = 'uv run python3 "$UNRESOLVED_FLAG" sample.py';
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [exactCommand(command)] });
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
  assert.equal(mapped?.commandClassification?.inspectionError, "source");
  assert.deepEqual(decisionFlags(evaluatePolicyRequest({ policy, ...mapped })), hardBlock);
});

test("shell boundaries rework: R67 search traversal uses only parsed options", async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-search-boundary-"));
  t.after(() => rm(cwd, { force: true, recursive: true }));
  for (const [command, root, expected] of [
    ["grep -e '--' -r catalog < in.txt", "catalog", [true, true]],
    ["rg -e '--' --hidden catalog > out.txt", "catalog", [true, true]],
    ["rg --regexp '--hidden' catalog", "catalog", [true, false]],
    ["rg --glob '--hidden' phrase -- catalog", "catalog", [true, false]],
    ["rg -e phrase -- catalog --hidden", "catalog", [true, false]],
    ["grep -epattern -e '-r' -- catalog", "catalog", [undefined, undefined]],
  ]) {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
    const target = mapped?.request?.targets.find(({ raw }) => raw === root);
    assert.ok(target, command);
    assert.deepEqual([target.recursiveSearch, target.searchIncludesHidden], expected, command);
  }
});

test(boundaryDecisionName("R23.7", "exact output reuse cannot approve a compound or a changed literal word inventory"), () => {
  const grant = 'label-tool ">"';
  const rules = { allowCommands: [exactCommand(grant)] };
  const strict = { requiresExactCommandAllow: true };
  assert.equal(boundaryDecision(grant + " > out.txt", rules, strict).outcome, "allow");
  for (const command of [grant + " > out.txt; second-label", grant + " extra > out.txt", "label-tool > out.txt"]) {
    assert.notEqual(boundaryDecision(command, rules, strict).outcome, "allow", command);
  }
});

function defaultShellDecision(command) {
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  const { request } = shellRequest(identityCwd, command);
  return evaluatePolicyRequest({ policy, request });
}

test("command rule matching folds only unquoted separators", () => {
  const wildcard = { allowCommands: [exactCommand("mytool run *")] };
  for (const command of ["mytool  run x", "mytool\trun x"]) {
    assert.equal(boundaryDecision(command, wildcard).outcome, "allow", command);
  }
  const exact = { allowCommands: [exactCommand('mytool run "two  words"')] };
  assert.equal(boundaryDecision('mytool  run "two  words"', exact).outcome, "allow");
  assert.notEqual(boundaryDecision('mytool run "two words"', exact).outcome, "allow");
});

test("conditional and loop arithmetic use the built-in no-op rule", () => {
  for (const command of ["if ((x>1)); then ls; fi", "while ((i<3)); do ls; done"]) {
    assert.equal(defaultShellDecision(command).outcome, "allow", command);
  }
});

test("literal home-relative executables use their basename without allowing expanding names", () => {
  for (const command of ["~/.cargo/bin/cargo build", "~/.local/bin/uv run pytest", "~/tools/custom/cargo build", "~/'[tools]'/cargo build"]) {
    assert.equal(defaultShellDecision(command).outcome, "allow", command);
  }
  assert.equal(classifyShellCommand("~/.local/bin/$TOOL sample").hardDenied, true);
});

test("quoted and escaped executables can use wildcard rules without deriving an exact grant", () => {
  for (const command of ['"cargo" build', "'npm' test", "\\rm -rf build"]) {
    assert.equal(defaultShellDecision(command).outcome, "allow", command);
  }
  const exact = { allowCommands: [exactCommand("label-tool sample")] };
  assert.notEqual(boundaryDecision('"label-tool" sample', exact).outcome, "allow");
});

test("combined stdout and stderr append retains checked writes", () => {
  const command = "echo hi &>> out.log";
  assert.equal(defaultShellDecision(command).outcome, "allow");
  assert.deepEqual(classifyShellCommand(command).pathAccesses.map(({ action, rawPath }) => [action, rawPath]), [["write", "out.log"]]);
});

test("compact redirects retain wildcard eligibility and checked targets", () => {
  for (const command of ["cat<a.js", "cat<<'EOF'\nlabel\nEOF"]) {
    assert.equal(defaultShellDecision(command).outcome, "allow", command);
  }
  const denied = { denyPaths: [{ pattern: "held.txt", actions: ["read"], reason: "Synthetic checked input" }] };
  assert.match(boundaryDecision("cat<held.txt", denied).reason, /Synthetic checked input/);
});

test("leading static redirects use wildcard compatibility without granting an exact rearrangement", async () => {
  const cwd = outsideRoot("guardme-leading-redirect-");
  await writeFile(join(cwd, "sample.js"), "// fixture\n");
  const policy = mergePolicyConfigs([sourcePolicyConfig("builtin", createBuiltInDefaultPolicy())]).config;
  for (const command of ["<sample.js cat", "< sample.js cat"]) {
    const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
    assert.ok("request" in mapped);
    assert.equal(evaluatePolicyRequest({ policy, ...mapped }).outcome, "allow", command);
    assert.ok(mapped.request.targets.some(({ action, raw }) => action === "read" && raw === "sample.js"));
    const exact = { allowCommands: [exactCommand("cat < sample.js")] };
    assert.notEqual(boundaryDecision(command, exact, { requiresExactCommandAllow: true }).outcome, "allow", command);
  }
  assert.equal(defaultShellDecision("<.env cat").outcome, "deny");
});

test("process substitutions in redirects check the nested command instead of inventing a filename", () => {
  for (const command of ["wc -l < <(ls)", "while read l; do echo label; done < <(ls)", "npm test > >(tee out.log)"]) {
    assert.equal(defaultShellDecision(command).outcome, "allow", command);
    assert.ok(classifyShellCommand(command).pathAccesses.every(({ rawPath }) => !rawPath.includes("(")), command);
  }
  assert.match(defaultShellDecision("wc -l < <(sudo ls)").reason, /Privilege escalation is blocked/);
  assert.ok(classifyShellCommand("wc -l < '<(ls)'").pathAccesses.some(({ rawPath }) => rawPath === "<(ls)"));
  assert.ok(classifyShellCommand("wc -l < <(ls).txt").pathAccesses.some(({ unresolvedRedirect }) => unresolvedRedirect));
  const tooDeep = `${"wc -l < <(".repeat(6)}ls${")".repeat(6)}`;
  assert.equal(defaultShellDecision(tooDeep).outcome, "deny");
});

test(boundaryDecisionName("R25.6", "known dynamic inline source requires review; ambiguous selection is terminal"), () => {
  for (const [command, error, review, outcome] of [
    ['python3 -c "$LABEL"', undefined, "once", "coach"],
    ['python3 $LABEL -c "# label"', "source", undefined, "deny"],
  ]) {
    const events = [];
    const result = classifyShellCommand(command, (...event) => events.push(event));
    assert.deepEqual([result.inspectionError, result.review?.mode, events], [error, review, []], command);
    assert.equal(boundaryDecision(command, { allowCommands: [exactCommand(command)] }).outcome, outcome, command);
  }
});

test(boundaryDecisionName("R67.1", "redirect policy uses checked identity for grants and both identities for protection"), async (t) => {
  const command = "> requested.txt label-tool";
  const checked = "/mock-peer/checked.txt";
  const target = { kind: "path", raw: "requested.txt", action: "write", absolutePath: identityCwd + "/requested.txt", canonicalPath: checked };
  const { classified } = shellRequest(identityCwd, command);
  assert.deepEqual(extractExecutableCommandSegments(command)[0]?.argv, ["label-tool"]);
  assert.ok(classified.pathAccesses.some(({ rawPath, action }) => rawPath === target.raw && action === target.action));
  const allowCommands = [exactCommand(command)];
  const allowPath = (pattern) => ({ pattern, actions: ["write"] });
  const decide = (rules) => boundaryDecision(command, { allowCommands, ...rules }, { targets: [target] });
  for (const pattern of [target.raw, checked]) {
    const denied = decide({ allowPaths: [allowPath(checked)], denyPaths: [allowPath(pattern)] });
    assert.deepEqual([denied.outcome, denied.matchedRules[0]?.category], ["deny", "denyPaths"], pattern);
  }
  assert.equal(decide({ allowPaths: [allowPath(checked)] }).outcome, "allow");
  assert.equal(decide({ allowPaths: [allowPath(target.absolutePath)] }).outcome, "deny");
  const cwd = await mkdtemp(join(tmpdir(), "guardme-boundary-identity-"));
  t.after(() => rm(cwd, { force: true, recursive: true }));
  const unresolved = "> missing/../requested.txt label-tool";
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command: unresolved } }, cwd);
  assert.ok(mapped?.request);
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [exactCommand(unresolved)] });
  assert.deepEqual(decisionFlags(evaluatePolicyRequest({ policy, ...mapped })), hardBlock);
});

test(boundaryDecisionName("R67.2", "native eligibility remains direct even when projected executable words match"), () => {
  const direct = "./label-bin sample > out.txt";
  const changedContext = "env -C staging ./label-bin sample > out.txt";
  const nativeExecutables = ["./label-bin"];
  for (const command of [direct, changedContext]) assert.deepEqual(extractExecutableCommandSegments(command)[0]?.argv, ["./label-bin", "sample"]);
  assert.equal(boundaryDecision(direct, {}, { nativeExecutables }).outcome, "allow");
  assert.notEqual(boundaryDecision(changedContext, {}, { nativeExecutables }).outcome, "allow");
});

test(boundaryDecisionName("R67.4", "rewritten-script review remains independent of redirect checks"), () => {
  const write = "printf label > demo.sh";
  const carrier = "> other.txt ./demo.sh";
  const command = write + "; " + carrier;
  const allowCommands = [exactCommand(write)];
  const result = boundaryDecision(command, { allowCommands });
  assert.equal(result.outcome, "coach");
  assert.match(result.reason, /also writes.*demo\.sh/);
  const denied = boundaryDecision(command, {
    allowCommands, denyPaths: [{ pattern: "other.txt", actions: ["write"], reason: "Synthetic output restriction" }],
  });
  assert.deepEqual([denied.outcome, denied.reason], ["deny", "Synthetic output restriction"]);
});

test(boundaryDecisionName("R68.1", "classification and request review markers override every automatic allow"), () => {
  const cases = [
    ["label-tool one", { allowCommands: [exactCommand("label-tool one")] }],
    ["label-tool one", { allowCommands: [exactCommand("label-tool *")] }],
    ["echo sample", {}], ["", {}],
  ];
  for (const marker of ["classification", "request"]) {
    for (const [command, rules] of cases) {
      const policy = policyFrom({ ...createEmptyPolicyConfig(), ...rules });
      const { request, classified } = shellRequest(identityCwd, command);
      const options = {
        policy, request: marker === "request" ? { ...request, reviewMode: "once" } : request,
        commandClassification: marker === "classification" ? { ...classified, review: { mode: "once", reason: "Synthetic program review" } } : classified,
      };
      const first = evaluatePolicyRequest(options);
      const second = evaluatePolicyRequest({ ...options, warnedFingerprints: new Set([first.fingerprint]) });
      assert.deepEqual([first.outcome, first.risk, first.reasonCode, second.outcome, second.choices], [
        "coach", "dangerous", "inspection-review", "needs-user-decision", ["allow-once", "deny-once"],
      ], marker + ": " + command);
      for (const decision of [first, second]) {
        assert.equal(isAgentAutomaticApprovalEligible(decision), false);
        assert.deepEqual([decision.suggestedCommandRule, decision.additionalCommandRules], [undefined, undefined]);
      }
    }
  }
});

test(boundaryDecisionName("R68.4", "review never replaces denials or changes ordinary consent choices"), () => {
  const command = "label-tool > held.txt";
  const reviewMode = "once";
  const denyReasons = [
    { denyCommands: [{ pattern: command, reason: "Synthetic command denial" }] },
    { denyPaths: [{ pattern: "held.txt", actions: ["write"], reason: "Synthetic path denial" }] },
  ];
  for (const rules of denyReasons) assert.equal(boundaryDecision(command, rules, { reviewMode }).outcome, "deny");
  assert.deepEqual(decisionFlags(boundaryDecision("label-tool >", {}, { reviewMode })), hardBlock);
  const marked = boundaryDecision(command, { allowCommands: [exactCommand(command)] }, { reviewMode });
  assert.deepEqual([marked.outcome, marked.reasonCode], ["coach", "inspection-review"]);
  assert.notEqual(boundaryDecision(command, {}, { reviewMode }).outcome, "allow");
  const { request, classified } = shellRequest(identityCwd, command);
  const options = { policy: policyFrom(createEmptyPolicyConfig()), request, commandClassification: classified };
  const ordinary = evaluatePolicyRequest(options);
  const prompted = evaluatePolicyRequest({ ...options, warnedFingerprints: new Set([ordinary.fingerprint]) });
  assert.equal(prompted.outcome, "needs-user-decision");
  assert.ok(prompted.choices.includes("allow-local"));
  assert.notEqual(prompted.reasonCode, "inspection-review");
});

test(boundaryDecisionName("R14.backend", "an exact grant cannot authorize an unresolved redirect filename"), () => {
  const command = 'label-tool > "$LABEL"';
  const result = boundaryDecision(command, { allowCommands: [exactCommand(command)] });
  assert.deepEqual(decisionFlags(result), hardBlock);
  assert.match(result.reason, /redirect.*(resolve|uncertain)|resolve.*redirect/i);
});


test(boundaryDecisionName("R14.merge", "combined output remains harmless only after independent path checks"), () => {
  const command = "printf sample &> report.txt";
  const strict = { requiresExactCommandAllow: true };
  assert.equal(boundaryDecision(command, {}, strict).outcome, "allow");
  const blocked = boundaryDecision(command, {
    allowCommands: [exactCommand(command)],
    denyPaths: [{ pattern: "report.txt", actions: ["write"], reason: "Synthetic output restriction" }],
  }, strict);
  assert.deepEqual([blocked.outcome, blocked.reason], ["deny", "Synthetic output restriction"]);
});

test(boundaryDecisionName("R14.merge-scratch", "a checked absolute scratch output does not disqualify an otherwise harmless invocation"), () => {
  const scratch = "/mock-scratch";
  const output = `${scratch}/report.txt`;
  const command = `bash ${scratch}/demo.sh > ${output} 2>&1`;
  const allowPaths = [{ pattern: `${scratch}/**`, actions: ["write"] }];
  const request = { scratchRoots: [scratch] };
  assert.equal(boundaryDecision(command, { allowPaths }, request).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowPaths }).outcome, "allow", "a path grant alone is not a harmless command grant");
  const denied = boundaryDecision(command, {
    allowPaths,
    denyPaths: [{ pattern: output, actions: ["write"], reason: "Synthetic scratch output restriction" }],
  }, request);
  assert.deepEqual([denied.outcome, denied.reason], ["deny", "Synthetic scratch output restriction"]);
});

test(boundaryDecisionName("R23.merge", "recognized quoted command lookup retains ordinary wildcard eligibility without new exact grants"), () => {
  const command = 'LABEL=sample "$(command -v label-tool)" "two  words"';
  const lookup = exactCommand("command -v *");
  const effective = 'label-tool "two  words"';
  const allowCommands = [lookup, exactCommand("label-tool *")];
  assert.equal(boundaryDecision(command, { allowCommands }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands: [lookup, exactCommand(effective)] }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands }, { requiresExactCommandAllow: true }).outcome, "allow");
  const blocked = boundaryDecision(command, { allowCommands, denyCommands: [{ pattern: effective, reason: "Synthetic lookup restriction" }] });
  assert.deepEqual([blocked.outcome, blocked.reason], ["deny", "Synthetic lookup restriction"]);
});

test(boundaryDecisionName("R23.merge-arithmetic", "the arithmetic carrier honors ordinary wildcard rules without an exact grant"), () => {
  const command = "for ((i=0; i<2; i++)); do echo sample; done";
  const allowCommands = [exactCommand(": *")];
  assert.equal(boundaryDecision(command, { allowCommands }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands }, { requiresExactCommandAllow: true }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands: [exactCommand(': "((i=0; i<2; i++))"')] }).outcome, "allow");
});

test(boundaryDecisionName("R23.merge-function", "expanded function statements honor ordinary wildcard rules without changing exact or path policy"), () => {
  const command = 'label_call() { label-tool "$@"; }; label_call "two  words" end > report.txt';
  const effective = 'label-tool "two  words" end';
  const allowCommands = [exactCommand('label-tool "two  words" *')];
  assert.equal(boundaryDecision(command, { allowCommands }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands }, { requiresExactCommandAllow: true }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands: [exactCommand(effective)] }).outcome, "allow");
  const commandDenied = boundaryDecision(command, {
    allowCommands, denyCommands: [{ pattern: effective, reason: "Synthetic function restriction" }],
  });
  assert.deepEqual([commandDenied.outcome, commandDenied.reason], ["deny", "Synthetic function restriction"]);
  const pathDenied = boundaryDecision(command, {
    allowCommands, denyPaths: [{ pattern: "report.txt", actions: ["write"], reason: "Synthetic redirect restriction" }],
  });
  assert.deepEqual([pathDenied.outcome, pathDenied.reason], ["deny", "Synthetic redirect restriction"]);
});

test(boundaryDecisionName("R25.merge", "an unknown executable keeps the hard-deny diagnostic"), () => {
  const command = '"$LABEL" sample';
  const result = boundaryDecision(command, { allowCommands: [exactCommand(command)] });
  assert.deepEqual(decisionFlags(result), hardBlock);
  assert.match(result.reason, /Shell-expanded command names/);
});

test(boundaryDecisionName("R14.merge-guidance", "unresolved redirects advise writing the path literally in mapped and direct decisions"), async (t) => {
  const cwd = await mkdtemp(join(tmpdir(), "guardme-redirect-guidance-"));
  t.after(() => rm(cwd, { force: true, recursive: true }));
  const command = 'printf sample > "report-$LABEL.txt"';
  const allowCommands = [exactCommand(command)];
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands });
  const mapped = await mapToolCallToPolicyRequest({ toolName: "bash", input: { command } }, cwd);
  assert.ok(mapped?.request);
  for (const decision of [evaluatePolicyRequest({ policy, ...mapped }), boundaryDecision(command, { allowCommands })]) {
    assert.deepEqual(decisionFlags(decision), hardBlock);
    assert.match(decision.reason, /write the path literally/);
  }
});


test("child invocations before code: R13 supplied, computed and submitted limit beats exact and family grants", () => {
  const noSegments = "> out.txt";
  const submitted = "nice ".repeat(6) + "cat leaf.txt";
  const transformed = "printf note";
  const zero = classifyShellCommand(noSegments);
  assert.deepEqual(extractExecutableCommandSegments(noSegments), []);
  const fromOriginal = classifyShellCommand(submitted);
  const inputs = [
    ["supplied, zero segments", noSegments, undefined, { ...zero, inspectionError: "limit" }],
    ["computed", submitted, undefined, undefined],
    ["submitted before transformation", transformed, submitted, { ...fromOriginal, rawCommand: transformed }],
  ];
  const outcomes = inputs.flatMap(([label, command, originalCommand, commandClassification]) => [
    ["exact", command], ["family", command.split(" ")[0] + " *"],
  ].map(([grant, pattern]) => {
    const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [exactCommand(pattern)] });
    const request = { ...shellRequest(identityCwd, command).request, originalCommand };
    const decision = evaluatePolicyRequest({ policy, request, commandClassification });
    return [label, grant, { ...decisionFlags(decision), prompt: decision.prompt, choices: decision.choices,
      automatic: isAgentAutomaticApprovalEligible(decision) }];
  }));
  assert.deepEqual(outcomes, inputs.flatMap(([label]) => ["exact", "family"].map((grant) =>
    [label, grant, { ...hardBlock, prompt: undefined, choices: undefined, automatic: false }])));
});

test("child invocations: R18 string children keep unresolved non-path arguments and known sibling reads", () => {
  for (const [argument, unresolved] of [['"$NOTE"', true], ['"$(printf note)$NOTE"', true], ['"$(printf note)"', false], ["note", false]]) {
    const command = `watch 'printf %s ${argument}; cat sibling.txt'`;
    const classified = classifyShellCommand(command);
    const child = extractExecutableCommandSegments(command).find(({ commandName, argv }) => commandName === "printf" && argv[1] === "%s");
    const decision = boundaryDecision(command, { allowCommands: [exactCommand(command)] });
    assert.ok(child, command);
    assert.deepEqual(classified.unresolvedChildren, unresolved ? [{ segmentId: child.segmentId, kind: "arguments" }] : undefined, command);
    assert.deepEqual([classified.inspectionError, classified.hardDenied, decision.outcome, decision.hard],
      unresolved ? ["source", true, "deny", true] : [undefined, false, "allow", undefined], command);
    assert.deepEqual(classified.pathAccesses.map(({ action, rawPath }) => [action, rawPath]), [["read", "sibling.txt"]], command);
  }
  const routed = classifyShellCommand(`watch 'sh -c "$NOTE"'`);
  assert.deepEqual([routed.inspectionError, routed.review?.mode], [undefined, "once"]);
});

test("child invocations: R18 a visible rule explains a hard unresolved-child denial without masking a limit", () => {
  const command = 'nice printf "%s" "$NOTE"';
  const reason = "Synthetic child command restriction";
  const denyCommands = [{ pattern: "printf *", reason }];
  const decision = boundaryDecision(command, { denyCommands, allowCommands: [exactCommand(command)] });
  assert.deepEqual(decisionFlags(decision), hardBlock);
  assert.equal(decision.reason, reason);
  assert.equal(decision.matchedRules[0]?.category, "denyCommands");
  assert.equal(isAgentAutomaticApprovalEligible(decision), false);

  const exhausted = `${command}; ${"nice ".repeat(6)}printf note`;
  const limit = boundaryDecision(exhausted, { denyCommands, allowCommands: [exactCommand(exhausted)] });
  assert.deepEqual(decisionFlags(limit), hardBlock);
  assert.match(limit.reason, /inspection limit/u);
});

test("child invocations: R18 a complete literal trap leaves authorization to its inspected callback", () => {
  const command = "trap 'printf note' EXIT";
  const allowCommands = [exactCommand("printf note")];
  assert.equal(boundaryDecision(command, { allowCommands }).outcome, "allow");
  assert.notEqual(boundaryDecision(command, { allowCommands }, { requiresExactCommandAllow: true }).outcome, "allow");
  assert.notEqual(boundaryDecision('trap "$NOTE" EXIT', { allowCommands }).outcome, "allow");
});

test("child invocations: R13 a complete supplied projection cannot hide submitted exhaustion", () => {
  const command = "> note.txt";
  const originalCommand = `${"nice ".repeat(6)}cat leaf.txt`;
  const policy = policyFrom({ ...createEmptyPolicyConfig(), allowCommands: [exactCommand(command)] });
  const request = { ...shellRequest(identityCwd, command).request, originalCommand };
  const decision = evaluatePolicyRequest({ policy, request, commandClassification: classifyShellCommand(command) });
  assert.deepEqual([decisionFlags(decision), isAgentAutomaticApprovalEligible(decision)], [hardBlock, false]);
});

test("child invocations before code: R66 exec data, stdin code and denial-only spellings keep separate gates", () => {
  const prefix = "command exec -a ./label.sh -- ";
  const observed = (command) => {
    const events = [];
    const result = classifyShellCommand(command, (...event) => events.push(event));
    return { result, events };
  };
  const data = observed(prefix + "cat < in.txt");
  const stdin = prefix + "sh -s <<< 'printf source-note'";
  const deniedBody = boundaryDecision(stdin, {
    allowCommands: [exactCommand(stdin)], denyCommands: [{ pattern: "printf source-note", reason: "Synthetic stdin body restriction" }],
  });
  const wrapped = prefix + 'note-tool "two words" < in.txt';
  const effective = 'note-tool "two words"';
  const [segment] = extractExecutableCommandSegments(wrapped);
  const denyReasons = [wrapped, effective].map((pattern) => boundaryDecision(wrapped, {
    allowCommands: [exactCommand(wrapped)], denyCommands: [{ pattern, reason: "Synthetic spelling restriction" }],
  }).reason);
  const unsupported = [prefix + "sh -s 0<&8", "command exec -z note-tool"].map((command) =>
    decisionFlags(boundaryDecision(command, { allowCommands: [exactCommand(command)] })));
  assert.deepEqual({
    data: [data.events, data.result.pathAccesses.map(({ action, rawPath }) => [action, rawPath])],
    stdin: [observed(stdin).events, commandRuleMatchCandidates(stdin).includes("printf source-note"), deniedBody.outcome, deniedBody.reason],
    views: [segment?.matchCandidates.includes(effective), segment?.allowCandidates.includes(effective),
      boundaryDecision(wrapped, { allowCommands: [exactCommand(effective)] }).outcome === "allow"],
    denyReasons, unsupported,
  }, {
    data: [[], [["read", "in.txt"]]],
    stdin: [[["stdin", "printf source-note\n"]], true, "deny", "Synthetic stdin body restriction"],
    views: [true, false, false],
    denyReasons: ["Synthetic spelling restriction", "Synthetic spelling restriction"], unsupported: [hardBlock, hardBlock],
  });
});
