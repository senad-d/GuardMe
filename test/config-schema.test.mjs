import assert from "node:assert/strict";
import { mkdir, mkdtemp, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { loadGuardMeConfig, loadPolicyConfigFile, resolvePolicyConfigPaths } from "../src/config/load-config.ts";
import { createBuiltInDefaultPolicy } from "../src/config/schema.ts";

test("built-in default policy includes approved hard-protection sections", () => {
  const defaults = createBuiltInDefaultPolicy();

  assert.equal(defaults.version, 1);
  assert.equal(defaults.approvalMode, "auto");
  assert.ok(defaults.zeroAccessPaths.some((rule) => rule.pattern === "~/.ssh/**"));
  assert.ok(defaults.noDeletePaths.some((rule) => rule.pattern.includes(".git")));
  const envSuffixRule = defaults.denyPaths.find((rule) => rule.pattern === "**/.env.*");
  assert.deepEqual(envSuffixRule?.actions, ["delete", "move", "rename"]);
  const skillAllowRules = defaults.allowPaths.filter((rule) =>
    ["**/.pi/skills", "**/.pi/skills/**", "**/.pi/skill", "**/.pi/skill/**"].includes(rule.pattern),
  );
  assert.equal(skillAllowRules.length, 4);
  assert.ok(skillAllowRules.every((rule) => rule.actions?.includes("read") && rule.actions?.includes("list")));
  const piDocsAllowRules = defaults.allowPaths.filter((rule) =>
    [
      "**/node_modules/@earendil-works",
      "**/node_modules/@earendil-works/**",
    ].includes(rule.pattern),
  );
  assert.equal(piDocsAllowRules.length, 2);
  assert.ok(piDocsAllowRules.every((rule) => JSON.stringify(rule.actions) === JSON.stringify(["read", "list"])));
  const nullSinkRule = defaults.allowPaths.find((rule) => rule.pattern === "/dev/null");
  assert.deepEqual(nullSinkRule?.actions, ["read", "write"]);
  assert.ok(defaults.allowCommands.some((rule) => rule.pattern === "pwd *"));
  assert.ok(defaults.allowCommands.some((rule) => rule.pattern === "ls *"));
  assert.ok(defaults.allowCommands.some((rule) => rule.pattern === "find *"));
  assert.ok(defaults.allowCommands.some((rule) => rule.pattern === "npm *"));
  assert.ok(defaults.allowCommands.some((rule) => rule.pattern === "node *"));
  assert.ok(defaults.allowCommands.some((rule) => rule.pattern === "git *"));
  const shellTestCommands = [
    "shellcheck --version",
    "shellcheck *",
    "bash -n *",
    "sh -n *",
    "shfmt -d *",
    "shfmt -l *",
    "checkbashisms *",
    "bashate *",
    "bats test/*.bats",
  ];
  for (const pattern of shellTestCommands) {
    assert.ok(defaults.allowCommands.some((rule) => rule.pattern === pattern), pattern);
  }
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "aws *"));
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "az *"));
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "gcloud *"));
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "sudoedit *"));
  for (const pattern of ["env", "printenv", "printenv *"]) {
    assert.equal(defaults.denyCommands.some((rule) => rule.pattern === pattern), false, pattern);
    assert.equal(defaults.allowCommands.some((rule) => rule.pattern === pattern), true, pattern);
  }
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "gh auth token*"));
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "git credential*"));
  assert.ok(defaults.denyCommands.some((rule) => rule.pattern === "npm config get *_authToken*"));
  assert.ok(defaults.dangerousCommands.some((rule) => rule.pattern === "git apply*"));
  assert.ok(defaults.dangerousCommands.some((rule) => rule.pattern === "git * core.hooksPath*"));
  assert.ok(defaults.dangerousCommands.some((rule) => rule.pattern === "npm pkg set*"));
  assert.ok(defaults.zeroAccessPaths.some((rule) => rule.pattern === "~/.pi/agent/auth.json"));
  for (const name of ["guardme*", "settings.json", "mcp.json", "SYSTEM.md", "APPEND_SYSTEM.md", "agent/**", "agents/**", "extensions/**", "skills/**", "prompts/**", "themes/**", "npm/**", "git/**"]) {
    assert.deepEqual(defaults.readOnlyPaths.find((rule) => rule.pattern === `**/.pi/${name}`)?.actions, ["read", "list"], name);
  }
  assert.ok(!defaults.readOnlyPaths.some((rule) => rule.pattern === "**/.pi/**"));
  assert.ok(defaults.noDeletePaths.some((rule) => rule.pattern === "**/.pi"));
  assert.ok(!defaults.readOnlyPaths.some((rule) => rule.pattern === "**.pi/**"));
  assert.ok(!defaults.allowCommands.some((rule) => rule.pattern === "if *"));
  assert.ok(defaults.protectedCredentialPaths.some((rule) => rule.pattern === "~/.aws/**"));
  assert.ok(!defaults.protectedCredentialPaths.some((rule) => rule.pattern.includes("*credential*")));
  assert.ok(!defaults.protectedCredentialPaths.some((rule) => rule.pattern.includes("*secret*")));
  assert.ok(!defaults.protectedCredentialPaths.some((rule) => rule.pattern.includes("*token*")));
  assert.ok(defaults.readOnlyPaths.some((rule) => rule.pattern === ".pi/agent/guardme-settings.json"));
  for (const pattern of ["pnpm *", "yarn *", "awk *", "sort *", "diff *", "xargs *", "[ *", "python3 *", "pip *"]) {
    assert.ok(defaults.allowCommands.some((rule) => rule.pattern === pattern), pattern);
  }
  const allowPatterns = defaults.allowCommands.map((rule) => rule.pattern);
  assert.equal(new Set(allowPatterns).size, allowPatterns.length, "allowCommands contains duplicate patterns");
});

test("built-in defaults allow security scanner command families", () => {
  const defaults = createBuiltInDefaultPolicy();
  for (const scanner of ["semgrep", "osv-scanner", "govulncheck", "gosec", "bandit", "pip-audit", "brakeman", "bundle-audit", "zizmor"]) {
    assert.ok(defaults.allowCommands.some((rule) => rule.pattern === `${scanner} *`), scanner);
  }
});

test("built-in user tool locations grant only read and list actions", () => {
  const defaults = createBuiltInDefaultPolicy();
  const nextDefaults = createBuiltInDefaultPolicy();
  for (const root of ["~/.local/share/fnm", "~/go/bin", "~/.cargo/bin", "~/.local/bin", "~/.gem"]) {
    for (const pattern of [root, `${root}/**`]) {
      const rule = defaults.allowPaths.find((candidate) => candidate.pattern === pattern);
      const nextRule = nextDefaults.allowPaths.find((candidate) => candidate.pattern === pattern);
      assert.ok(rule, pattern);
      assert.deepEqual(rule.actions, ["read", "list"], pattern);
      assert.deepEqual(nextRule, rule, pattern);
      assert.notEqual(nextRule, rule, pattern);
      assert.notEqual(nextRule.actions, rule.actions, pattern);
    }
  }
});

test("built-in temp policy preserves root and descendant patterns, order, actions and fresh rule objects", () => {
  const roots = ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp", "/var/folders/*/*/T", "/private/var/folders/*/*/T"];
  const defaults = createBuiltInDefaultPolicy();
  const nextDefaults = createBuiltInDefaultPolicy();
  const tempRules = defaults.allowPaths.slice(-12);
  const nextTempRules = nextDefaults.allowPaths.slice(-12);

  assert.deepEqual(tempRules.map((rule) => rule.pattern), [...roots, ...roots.map((root) => `${root}/**`)]);
  assert.deepEqual(nextTempRules, tempRules);
  for (const [index, rule] of tempRules.entries()) {
    assert.deepEqual(rule.actions, ["read", "list", "write", "edit", "delete", "move", "rename"]);
    assert.equal(rule.reason, index < roots.length
      ? "Operating-system temp directory root, so copying or listing into it works like its contents."
      : "Operating-system temp directory: scratch files, logs and downloads agents create while working. Credential-like names and .env files stay protected.");
    assert.notEqual(rule, nextTempRules[index]);
    assert.notEqual(rule.actions, nextTempRules[index].actions);
  }
});

test("config path resolution uses approved global and local policy paths", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-config-paths-"));
  const home = join(root, "home");
  const cwd = join(root, "project");

  const paths = resolvePolicyConfigPaths(cwd, home);

  assert.equal(paths.globalPolicyPath, join(home, ".pi", "agent", "guardme.yaml"));
  assert.equal(paths.localPolicyPath, join(cwd, ".pi", "guardme.yaml"));
  assert.equal(paths.displayGlobalPolicyPath, "~/.pi/agent/guardme.yaml");
  assert.equal(paths.displayLocalPolicyPath, ".pi/guardme.yaml");
});

test("missing config files are accepted and load built-in defaults", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-missing-config-"));
  const home = join(root, "home");
  const cwd = join(root, "project");

  const loaded = await loadGuardMeConfig({ cwd, homeDir: home });

  assert.equal(loaded.files.length, 2);
  assert.ok(loaded.files.every((file) => file.found === false));
  assert.deepEqual(loaded.diagnostics, []);
  assert.ok(loaded.config.zeroAccessPaths.some((rule) => rule.pattern === "~/.ssh/**"));
});

test("policy reads refuse symlinked config paths", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-config-read-symlink-"));
  const cwd = join(root, "project");
  const outside = join(root, "outside");
  await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
  await mkdir(outside, { recursive: true });
  const outsidePolicy = join(outside, "guardme.yaml");
  const localPolicy = join(cwd, ".pi", "guardme.yaml");
  await writeFile(outsidePolicy, "version: 1\nallowCommands:\n  - pattern: \"npm *\"\n", "utf8");
  try {
    await symlink(outsidePolicy, localPolicy);
  } catch (error) {
    if (error && typeof error === "object" && "code" in error && ["EACCES", "EPERM"].includes(String(error.code))) {
      return;
    }
    throw error;
  }

  const loaded = await loadPolicyConfigFile(localPolicy, "local");

  assert.equal(loaded.found, false);
  assert.equal(loaded.config.allowCommands.length, 0);
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.symlinkRejected"));
});

test("oversized policy files are rejected before parsing", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-config-too-large-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(policyPath, "#".repeat(1024 * 1024 + 1), "utf8");

  const loaded = await loadPolicyConfigFile(policyPath, "global");

  assert.equal(loaded.found, false);
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.fileTooLarge"));
});

test("valid YAML policy parses all supported sections", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-valid-config-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 1
allowPaths:
  - pattern: "src/**"
    actions: [read, list, write, edit]
    reason: "Project source"
denyPaths:
  - pattern: "**/.env*"
zeroAccessPaths:
  - pattern: "~/.ssh/**"
readOnlyPaths:
  - pattern: "docs/**"
noDeletePaths:
  - pattern: ".git/**"
allowCommands:
  - pattern: "npm run test*"
denyCommands:
  - pattern: "sudo *"
dangerousCommands:
  - pattern: "rm -rf *"
protectedCredentialPaths:
  - pattern: "~/.aws/**"
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.equal(loaded.found, true);
  assert.deepEqual(loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error"), []);
  assert.equal(loaded.config.allowPaths[0]?.pattern, "src/**");
  assert.deepEqual(loaded.config.allowPaths[0]?.actions, ["read", "list", "write", "edit"]);
  assert.equal(loaded.config.denyCommands[0]?.pattern, "sudo *");
  assert.equal(loaded.config.protectedCredentialPaths[0]?.pattern, "~/.aws/**");
});

test("guarded tool mappings validate shell and path aliases", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-tool-mappings-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(policyPath, `version: 1
guardedTools:
  pwsh: bash
  reader: read
  patcher: edit
`, "utf8");

  const loaded = await loadPolicyConfigFile(policyPath, "global");

  assert.deepEqual(loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error"), []);
  assert.deepEqual(loaded.config.guardedTools, { pwsh: "bash", reader: "read", patcher: "edit" });
});

test("invalid guarded tool mappings are rejected with source-aware diagnostics", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-invalid-tool-mappings-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(policyPath, `version: 1
guardedTools:
  bash: read
  pwsh: unsupported
  duplicate: bash
  duplicate: read
`, "utf8");

  const loaded = await loadPolicyConfigFile(policyPath, "local");
  const errors = loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error");

  assert.deepEqual(loaded.config.guardedTools, { duplicate: "bash" });
  assert.ok(errors.some((diagnostic) => diagnostic.code === "config.reservedGuardedTool"));
  assert.ok(errors.some((diagnostic) => diagnostic.code === "config.invalidGuardedToolContract"));
  assert.ok(errors.some((diagnostic) => diagnostic.code === "yaml.duplicateGuardedTool"));
  assert.ok(errors.every((diagnostic) => diagnostic.source?.kind === "local"));
  assert.ok(errors.every((diagnostic) => diagnostic.source?.path === policyPath));
});

test("quoted YAML scalars round-trip generated escapes", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-quoted-config-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 1
allowCommands:
  - pattern: "echo \\"quoted\\" path\\\\name"
    reason: "Reason with \\"quotes\\" and backslash \\\\"
denyCommands:
  - pattern: 'sudo ''literal'' *'
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.deepEqual(loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error"), []);
  assert.equal(loaded.config.allowCommands[0]?.pattern, 'echo "quoted" path\\name');
  assert.equal(loaded.config.allowCommands[0]?.reason, 'Reason with "quotes" and backslash \\');
  assert.equal(loaded.config.denyCommands[0]?.pattern, "sudo 'literal' *");
});

test("YAML comments are ignored only outside quoted scalars", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-comment-config-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 1
allowCommands:
  - pattern: 'echo ''#not-comment'' # still inside value'
    reason: "double # hash with \\\"escaped quote\\\"" # trailing comment
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.deepEqual(loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error"), []);
  assert.equal(loaded.config.allowCommands[0]?.pattern, "echo '#not-comment' # still inside value");
  assert.equal(loaded.config.allowCommands[0]?.reason, 'double # hash with "escaped quote"');
});

test("YAML comments require separation before hash in unquoted scalars", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-comment-separation-config-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 1
allowCommands:
  - pattern: echo foo#literal
    reason: keep#literal # trailing comment
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.deepEqual(loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error"), []);
  assert.equal(loaded.config.allowCommands[0]?.pattern, "echo foo#literal");
  assert.equal(loaded.config.allowCommands[0]?.reason, "keep#literal");
});

test("unsupported policy versions report diagnostics and ignore rules", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-unsupported-config-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 999
allowPaths:
  - pattern: "unsafe/**"
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.equal(loaded.config.allowPaths.length, 0);
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.unsupportedVersion"));
});

test("invalid path rule actions do not become broad allow rules", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-invalid-actions-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 1
allowPaths:
  - pattern: "/tmp/**"
    actions: read
  - pattern: "../outside/**"
    actions: [shell]
  - pattern: "src/**"
    actions: []
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.equal(loaded.config.allowPaths.length, 0);
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.actionsNotArray"));
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.invalidPathAction"));
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.actionsEmpty"));
});

test("command rule actions are rejected instead of silently ignored", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-command-actions-"));
  const policyPath = join(root, "guardme.yaml");
  await writeFile(
    policyPath,
    `version: 1
allowCommands:
  - pattern: "npm *"
    actions: [read]
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "local");

  assert.equal(loaded.config.allowCommands.length, 0);
  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.commandActionsUnsupported"));
});

test("malformed config returns diagnostics with file source information", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-bad-config-"));
  await mkdir(join(root, ".pi", "agent"), { recursive: true });
  const policyPath = join(root, ".pi", "guardme.yaml");
  await writeFile(
    policyPath,
    `version: one
allowPaths: "src/**"
denyPaths:
  - reason: "missing pattern"
`,
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(policyPath, "global");
  const errors = loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error");

  assert.equal(loaded.found, true);
  assert.ok(errors.length >= 3);
  assert.ok(errors.every((diagnostic) => diagnostic.source?.kind === "global"));
  assert.ok(errors.every((diagnostic) => diagnostic.source?.path === policyPath));
  assert.ok(errors.some((diagnostic) => diagnostic.code === "config.invalidVersion"));
  assert.ok(errors.some((diagnostic) => diagnostic.code === "config.sectionNotArray"));
  assert.ok(errors.some((diagnostic) => diagnostic.code === "config.missingPattern"));
});

test("unknown rule keys report warnings including the actions typo", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-schema-unknown-key-"));
  const cwd = join(root, "project");
  await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
  const paths = resolvePolicyConfigPaths(cwd, join(root, "home"));
  await writeFile(
    paths.localPolicyPath,
    ["version: 1", "", "allowPaths:", "  - pattern: \"docs/**\"", "    action: [read]", ""].join("\n"),
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(paths.localPolicyPath, "local");

  const warning = loaded.diagnostics.find((diagnostic) => diagnostic.code === "config.unknownRuleKey");
  assert.ok(warning);
  assert.match(warning.message, /Did you mean 'actions'/);
  assert.equal(loaded.config.allowPaths.length, 1);
});

test("duplicate top-level sections merge instead of replacing earlier rules", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-schema-duplicate-section-"));
  const cwd = join(root, "project");
  await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
  const paths = resolvePolicyConfigPaths(cwd, join(root, "home"));
  await writeFile(
    paths.localPolicyPath,
    [
      "version: 1",
      "",
      "denyPaths:",
      "  - pattern: \"**/.env\"",
      "",
      "denyPaths:",
      "  - pattern: \"secrets/**\"",
      "",
    ].join("\n"),
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(paths.localPolicyPath, "local");

  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "yaml.duplicateSection"));
  assert.ok(loaded.config.denyPaths.some((rule) => rule.pattern === "**/.env"));
  assert.ok(loaded.config.denyPaths.some((rule) => rule.pattern === "secrets/**"));
});

test("deny-direction rules with invalid actions fail safe to all actions", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-schema-deny-actions-"));
  const cwd = join(root, "project");
  await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
  const paths = resolvePolicyConfigPaths(cwd, join(root, "home"));
  await writeFile(
    paths.localPolicyPath,
    [
      "version: 1",
      "",
      "denyPaths:",
      "  - pattern: \"**/.env.local\"",
      "    actions: [reed]",
      "",
      "allowPaths:",
      "  - pattern: \"docs/**\"",
      "    actions: [reed]",
      "",
    ].join("\n"),
    "utf8",
  );

  const loaded = await loadPolicyConfigFile(paths.localPolicyPath, "local");

  assert.ok(loaded.diagnostics.some((diagnostic) => diagnostic.code === "config.denyRuleActionsFallback"));
  assert.equal(loaded.config.denyPaths.length, 1);
  assert.equal(loaded.config.denyPaths[0]?.actions, undefined);
  assert.equal(loaded.config.allowPaths.length, 0);
});

test("untrusted projects warn only when a local policy file exists", async () => {
  const root = await mkdtemp(join(tmpdir(), "guardme-schema-untrusted-warn-"));
  const cwd = join(root, "project");
  await mkdir(cwd, { recursive: true });

  const withoutFile = await loadGuardMeConfig({ cwd, homeDir: join(root, "home"), loadLocalPolicy: false });
  assert.equal(
    withoutFile.diagnostics.some((diagnostic) => diagnostic.code === "config.localPolicySkippedUntrustedProject"),
    false,
  );

  await mkdir(join(cwd, ".pi", "agent"), { recursive: true });
  await writeFile(join(cwd, ".pi", "guardme.yaml"), "version: 1\napprovalMode: agent\n", "utf8");
  const withFile = await loadGuardMeConfig({ cwd, homeDir: join(root, "home"), loadLocalPolicy: false });
  const warning = withFile.diagnostics.find((diagnostic) => diagnostic.code === "config.localPolicySkippedUntrustedProject");

  assert.ok(warning);
  assert.equal(warning.severity, "warning");
  assert.match(warning.message, /not trusted/i);
  assert.equal(withFile.config.approvalMode, "auto");
});
