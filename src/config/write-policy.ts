import { mkdir, readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, posix, resolve } from "node:path";

import { POLICY_VERSION } from "../constants.ts";
import { POLICY_ACTIONS, type PathTarget, type PolicyAction, type PolicyDecision, type PolicyDiagnostic, type PolicyRequest, type UserDecision } from "../policy/action.ts";
import { commandSeparatorSpelling } from "../policy/commands.ts";
import { hasCommandGlob } from "../policy/evaluate.ts";
import { redactSensitiveText } from "../policy/redact.ts";
import { gitLsFiles } from "../policy/shell-target-facts.ts";
import { ensureGitIgnoreEntries } from "../state/warnings.ts";
import { getSessionMemoryPolicy, loadPolicyConfigFile, projectPolicyRoot, resolvePolicyConfigPaths, setSessionMemoryPolicy } from "./load-config.ts";
import { existingSymlinkInPath, isPathInsideRoot, writeTextAtomically } from "./safe-fs.ts";
import {
  COMMAND_RULE_SECTIONS,
  type CommandRuleSection,
  type GuardMePolicyConfig,
  type GuardMeRule,
  PATH_RULE_SECTIONS,
  type PathRuleSection,
  createEmptyPolicyConfig,
} from "./schema.ts";

export type PolicyWriteScope = "local" | "global" | "session";
type WritableRuleSection = PathRuleSection | CommandRuleSection;
type PolicyWriteRuleSource = { readonly kind: PolicyWriteScope; readonly path: string };

const PATH_RULE_SECTION_SET: ReadonlySet<string> = new Set(PATH_RULE_SECTIONS);
const COMMAND_RULE_SECTION_SET: ReadonlySet<string> = new Set(COMMAND_RULE_SECTIONS);
const POLICY_ACTION_ORDER = new Map<PolicyAction, number>(POLICY_ACTIONS.map((action, index) => [action, index]));

export interface PersistUserDecisionRuleOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  readonly policyPath?: string;
  readonly scope: PolicyWriteScope;
  readonly decision: UserDecision;
  readonly request: PolicyRequest;
  /** Other command patterns covered by the same saved allow. */
  readonly additionalCommandRules?: readonly string[];
  readonly hardDenied?: boolean;
  /** Save the path as written instead of its directory. */
  readonly exactPath?: boolean;
  readonly reason?: string;
}

export interface PersistUserDecisionRuleResult {
  readonly saved: boolean;
  readonly path: string;
  readonly section?: WritableRuleSection;
  readonly diagnostics: readonly PolicyDiagnostic[];
  readonly reason?: string;
}

export interface AppendPolicyConfigRule {
  readonly section: WritableRuleSection;
  readonly rule: GuardMeRule;
}

export interface AppendPolicyConfigRulesOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  readonly policyPath?: string;
  readonly scope: PolicyWriteScope;
  readonly rules: readonly AppendPolicyConfigRule[];
}

export interface AppendPolicyConfigRulesResult {
  readonly saved: boolean;
  readonly path: string;
  readonly diagnostics: readonly PolicyDiagnostic[];
  readonly added: number;
  readonly skipped: number;
  readonly created: boolean;
  readonly reason?: string;
}

export interface PolicyWriteTargetValidationOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  readonly path: string;
  readonly scope: PolicyWriteScope;
}

export interface PolicyWriteTargetValidationResult {
  readonly safe: boolean;
  readonly diagnostics: readonly PolicyDiagnostic[];
  readonly reason?: string;
}

type PreparedDecisionRule =
  | { readonly ok: true; readonly rule: { readonly section: WritableRuleSection; readonly rule: GuardMeRule } }
  | { readonly ok: false; readonly result: PersistUserDecisionRuleResult };

function rejectedDecisionResult(
  path: string,
  scope: PolicyWriteScope,
  code: string,
  message: string,
  reason: string,
): PersistUserDecisionRuleResult {
  return {
    saved: false,
    path,
    diagnostics: [{ severity: "error", code, message, source: { kind: scope, path }, path }],
    reason,
  };
}

function prepareDecisionRule(options: PersistUserDecisionRuleOptions, path: string, command: string | undefined): PreparedDecisionRule {
  if (isAllowDecision(options.decision) && options.hardDenied) {
    return {
      ok: false,
      result: rejectedDecisionResult(
        path,
        options.scope,
        "policyWrite.hardDenyAllowRejected",
        "GuardMe refused to save an allow rule for a hard-denied action.",
        "Hard-denied actions cannot be converted into allow rules.",
      ),
    };
  }

  const rule = ruleFromDecision(options, command);
  if (!rule) {
    return {
      ok: false,
      result: rejectedDecisionResult(
        path,
        options.scope,
        "policyWrite.unsupportedDecision",
        `Unsupported GuardMe user decision '${options.decision}'.`,
        "Unsupported GuardMe user decision.",
      ),
    };
  }
  if ("rejected" in rule) {
    return { ok: false, result: rejectedDecisionResult(path, options.scope, rule.code, rule.message, rule.reason) };
  }
  return { ok: true, rule };
}

export async function persistUserDecisionRule(
  options: PersistUserDecisionRuleOptions,
): Promise<PersistUserDecisionRuleResult> {
  const path = options.policyPath ?? policyPathForScope(options.scope, options.cwd, options.homeDir);
  const preparedRule = prepareDecisionRule(options, path, options.request.command);
  if (!preparedRule.ok) {
    return preparedRule.result;
  }
  const rule = preparedRule.rule;
  const rules = [rule];
  if (rule.section === "allowCommands") {
    for (const command of options.additionalCommandRules ?? []) {
      const additional = prepareDecisionRule(options, path, command);
      if (!additional.ok) {
        return additional.result;
      }
      rules.push(additional.rule);
    }
  }
  if (path === SESSION_MEMORY_PATH) {
    setSessionMemoryPolicy(appendRulesToConfig(getSessionMemoryPolicy(), rules, 0).config);
    return { saved: true, path, section: rule.section, diagnostics: [] };
  }

  const safety = await validatePolicyWriteTarget({ cwd: options.cwd, homeDir: options.homeDir, path, scope: options.scope });
  if (!safety.safe) {
    return {
      saved: false,
      path,
      section: rule.section,
      diagnostics: safety.diagnostics,
      reason: safety.reason,
    };
  }

  const loaded = await loadPolicyConfigFile(path, options.scope);
  const errors = loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error");
  if (errors.length > 0) {
    return {
      saved: false,
      path,
      section: rule.section,
      diagnostics: loaded.diagnostics,
      reason: "Existing GuardMe YAML has validation errors or could not be loaded safely; refusing to rewrite it automatically.",
    };
  }

  const baseConfig = loaded.found ? loaded.config : createEmptyPolicyConfig(POLICY_VERSION);
  const { config, addedRules } = appendRulesToConfig(baseConfig, rules, 0);
  if (addedRules.length === 0) {
    return {
      saved: true,
      path,
      section: rule.section,
      diagnostics: loaded.diagnostics,
      reason: "An identical GuardMe policy rule already exists; nothing was written.",
    };
  }

  const text = loaded.found ? await readFile(path, "utf8") : "";
  const nextText = loaded.found && text.trim().length > 0
    ? appendRulesToPolicyYamlText(text, addedRules)
    : renderPolicyConfigYaml(config);
  await writePolicyTextAtomically(path, nextText, { cwd: options.cwd, homeDir: options.homeDir, scope: options.scope });

  return {
    saved: true,
    path,
    section: rule.section,
    diagnostics: loaded.diagnostics,
  };
}

export async function appendPolicyConfigRules(
  options: AppendPolicyConfigRulesOptions,
): Promise<AppendPolicyConfigRulesResult> {
  const path = options.policyPath ?? policyPathForScope(options.scope, options.cwd, options.homeDir);
  const source = { kind: options.scope, path } as const;
  const safety = await validatePolicyWriteTarget({ cwd: options.cwd, homeDir: options.homeDir, path, scope: options.scope });
  if (!safety.safe) {
    return {
      saved: false,
      path,
      diagnostics: safety.diagnostics,
      added: 0,
      skipped: 0,
      created: false,
      reason: safety.reason,
    };
  }

  const loaded = await loadPolicyConfigFile(path, options.scope);
  const errors = loaded.diagnostics.filter((diagnostic) => diagnostic.severity === "error");
  if (errors.length > 0) {
    return {
      saved: false,
      path,
      diagnostics: loaded.diagnostics,
      added: 0,
      skipped: 0,
      created: false,
      reason: "Existing GuardMe YAML has validation errors or could not be loaded safely; refusing to update it automatically.",
    };
  }

  const preparedRules = prepareAppendRules(options.rules, source, loaded.diagnostics, path, !loaded.found);
  if (!preparedRules.ok) {
    return preparedRules.result;
  }

  const appendResult = appendRulesToConfig(
    loaded.found ? loaded.config : createEmptyPolicyConfig(POLICY_VERSION),
    preparedRules.rules,
    options.rules.length - preparedRules.rules.length,
  );
  if (appendResult.addedRules.length === 0) {
    return noAppendRulesResult(path, loaded.diagnostics, appendResult.skipped, !loaded.found);
  }

  const text = loaded.found ? await readFile(path, "utf8") : "";
  const nextText = loaded.found && text.trim().length > 0
    ? appendRulesToPolicyYamlText(text, appendResult.addedRules)
    : renderPolicyConfigYaml(appendResult.config);
  await writePolicyTextAtomically(path, nextText, { cwd: options.cwd, homeDir: options.homeDir, scope: options.scope });

  return {
    saved: true,
    path,
    diagnostics: loaded.diagnostics,
    added: appendResult.addedRules.length,
    skipped: appendResult.skipped,
    created: !loaded.found,
  };
}

type PreparedAppendRulesResult =
  | { readonly ok: true; readonly rules: readonly AppendPolicyConfigRule[] }
  | { readonly ok: false; readonly result: AppendPolicyConfigRulesResult };

function prepareAppendRules(
  rules: readonly AppendPolicyConfigRule[],
  source: PolicyWriteRuleSource,
  diagnostics: readonly PolicyDiagnostic[],
  path: string,
  created: boolean,
): PreparedAppendRulesResult {
  const normalizedRules: AppendPolicyConfigRule[] = [];
  for (const entry of rules) {
    const normalizedRule = normalizeAppendRule(entry.section, entry.rule);
    if (!normalizedRule) {
      continue;
    }
    const secretDiagnostic = secretCommandRuleDiagnostic(entry.section, normalizedRule, source);
    if (secretDiagnostic) {
      return {
        ok: false,
        result: {
          saved: false,
          path,
          diagnostics: [...diagnostics, secretDiagnostic],
          added: 0,
          skipped: 0,
          created,
          reason: "Command contains secret-like values; add a sanitized policy rule manually.",
        },
      };
    }
    normalizedRules.push({ section: entry.section, rule: normalizedRule });
  }
  return { ok: true, rules: normalizedRules };
}

interface AppendRulesToConfigResult {
  readonly config: GuardMePolicyConfig;
  readonly addedRules: readonly AppendPolicyConfigRule[];
  readonly skipped: number;
}

function appendRulesToConfig(
  initialConfig: GuardMePolicyConfig,
  normalizedRules: readonly AppendPolicyConfigRule[],
  initiallySkipped: number,
): AppendRulesToConfigResult {
  let config = initialConfig;
  const addedRules: AppendPolicyConfigRule[] = [];
  let skipped = initiallySkipped;
  for (const entry of normalizedRules) {
    const nextConfig = appendRule(config, entry.section, entry.rule);
    if (nextConfig === config) {
      skipped += 1;
      continue;
    }
    config = nextConfig;
    addedRules.push(entry);
  }
  return { config, addedRules, skipped };
}

function noAppendRulesResult(
  path: string,
  diagnostics: readonly PolicyDiagnostic[],
  skipped: number,
  created: boolean,
): AppendPolicyConfigRulesResult {
  return {
    saved: false,
    path,
    diagnostics,
    added: 0,
    skipped,
    created,
    reason: skipped > 0 ? "No new GuardMe rules to append; all submitted rules already exist." : "No GuardMe rules were submitted.",
  };
}

export async function validatePolicyWriteTarget(
  options: PolicyWriteTargetValidationOptions,
): Promise<PolicyWriteTargetValidationResult> {
  const targetPath = resolve(options.path);
  const scopeRoot = policyWriteScopeRoot(options, targetPath);
  const source = { kind: options.scope, path: targetPath } as const;

  if (!isPathInsideRoot(scopeRoot, targetPath)) {
    return {
      safe: false,
      diagnostics: [
        {
          severity: "error",
          code: "policyWrite.pathEscapesScope",
          message: `Refusing to write GuardMe ${options.scope} policy outside its expected scope.`,
          source,
          path: targetPath,
        },
      ],
      reason: `GuardMe ${options.scope} policy path is outside its expected scope.`,
    };
  }

  const targetSymlink = await existingSymlinkInPath(targetPath, scopeRoot, true);
  if (targetSymlink) {
    return {
      safe: false,
      diagnostics: [
        {
          severity: "error",
          code: "policyWrite.symlinkRejected",
          message: "Refusing to write GuardMe policy through a symbolic link.",
          source,
          path: targetSymlink,
        },
      ],
      reason: "GuardMe policy writes do not follow symbolic links.",
    };
  }

  return { safe: true, diagnostics: [] };
}

function policyWriteScopeRoot(options: PolicyWriteTargetValidationOptions, targetPath: string): string {
  if (options.scope === "global") {
    return resolve(options.homeDir ?? homedir());
  }
  // The session file is wherever the orchestrator put it.
  return options.scope === "session" ? dirname(targetPath) : projectPolicyRoot(options.cwd);
}

export async function writePolicyConfigFile(
  path: string,
  config: GuardMePolicyConfig,
  options: Omit<PolicyWriteTargetValidationOptions, "path">,
): Promise<void> {
  const safety = await validatePolicyWriteTarget({ ...options, path });
  if (!safety.safe) {
    throw new Error(safety.reason ?? "Unsafe GuardMe policy write target.");
  }
  assertNoSecretCommandRules(config);
  await writePolicyTextAtomically(path, renderPolicyConfigYaml(config), options);
}

export function renderPolicyConfigYaml(config: GuardMePolicyConfig): string {
  const lines: string[] = [`version: ${POLICY_VERSION}`];
  if (config.approvalMode) {
    lines.push(`approvalMode: ${config.approvalMode}`);
  }
  appendGuardedToolsYaml(lines, config);
  appendRuleSectionsYaml(lines, config);
  return `${lines.join("\n")}\n`;
}

function appendGuardedToolsYaml(lines: string[], config: GuardMePolicyConfig): void {
  const entries = Object.entries(config.guardedTools ?? {}).sort(([left], [right]) => left.localeCompare(right));
  if (entries.length === 0) {
    return;
  }
  lines.push("", "guardedTools:");
  for (const [name, contract] of entries) {
    lines.push(`  ${quoteYaml(name)}: ${contract}`);
  }
}

function appendRuleSectionsYaml(lines: string[], config: GuardMePolicyConfig): void {
  for (const section of [...PATH_RULE_SECTIONS, ...COMMAND_RULE_SECTIONS]) {
    const rules = config[section];
    if (rules.length === 0) {
      continue;
    }
    lines.push("", `${section}:`);
    for (const rule of rules) {
      appendRuleYaml(lines, rule);
    }
  }
}

function appendRuleYaml(lines: string[], rule: GuardMeRule): void {
  lines.push(`  - pattern: ${quoteYaml(rule.pattern)}`);
  if (rule.actions && rule.actions.length > 0) {
    lines.push(`    actions: [${rule.actions.join(", ")}]`);
  }
  if (rule.reason) {
    lines.push(`    reason: ${quoteYaml(rule.reason)}`);
  }
}

function appendRulesToPolicyYamlText(text: string, rules: readonly AppendPolicyConfigRule[]): string {
  const groupedRules = groupAppendRulesBySection(rules);
  return groupedRules.reduce((currentText, [section, sectionRules]) => appendRulesToSectionText(currentText, section, sectionRules), normalizeLineEndings(text));
}

function groupAppendRulesBySection(rules: readonly AppendPolicyConfigRule[]): readonly (readonly [WritableRuleSection, readonly GuardMeRule[]])[] {
  return [...PATH_RULE_SECTIONS, ...COMMAND_RULE_SECTIONS].flatMap((section) => {
    const sectionRules = rules.filter((entry) => entry.section === section).map((entry) => entry.rule);
    return sectionRules.length > 0 ? [[section, sectionRules] as const] : [];
  });
}

function appendRulesToSectionText(
  text: string,
  section: WritableRuleSection,
  rules: readonly GuardMeRule[],
): string {
  const body = text.endsWith("\n") ? text.slice(0, -1) : text;
  const lines = body.length > 0 ? body.split("\n") : [];
  const renderedRules = rules.flatMap((rule) => renderRuleYamlLines(rule));
  const sectionIndex = findLastSectionIndex(lines, section);

  if (sectionIndex < 0) {
    if (lines.length > 0 && lines.at(-1)?.trim() !== "") {
      lines.push("");
    }
    lines.push(`${section}:`, ...renderedRules);
    return `${lines.join("\n")}\n`;
  }

  let insertIndex = lines.length;
  for (let index = sectionIndex + 1; index < lines.length; index += 1) {
    const line = lines[index] ?? "";
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith("#")) {
      continue;
    }
    if (!line.startsWith(" ")) {
      insertIndex = index;
      while (insertIndex > sectionIndex + 1 && lines[insertIndex - 1]?.trim() === "") {
        insertIndex -= 1;
      }
      break;
    }
  }
  lines.splice(insertIndex, 0, ...renderedRules);
  return `${lines.join("\n")}\n`;
}

function renderRuleYamlLines(rule: GuardMeRule): string[] {
  const lines = [`  - pattern: ${quoteYaml(rule.pattern)}`];
  if (rule.actions && rule.actions.length > 0) {
    lines.push(`    actions: [${rule.actions.join(", ")}]`);
  }
  if (rule.reason) {
    lines.push(`    reason: ${quoteYaml(rule.reason)}`);
  }
  return lines;
}

function findLastSectionIndex(lines: readonly string[], section: WritableRuleSection): number {
  let foundIndex = -1;
  // Match only top-level (column-0) section headers: an indented rule property
  // whose key equals a section name must not become an append target.
  const sectionPattern = new RegExp(String.raw`^${section}:\s*(?:#.*)?$`);
  for (const [index, line] of lines.entries()) {
    if (sectionPattern.test(line)) {
      foundIndex = index;
    }
  }
  return foundIndex;
}

function normalizeLineEndings(text: string): string {
  return text.replaceAll(/\r\n?/g, "\n");
}

function normalizeAppendRule(section: WritableRuleSection, rule: GuardMeRule): GuardMeRule | undefined {
  const pattern = rule.pattern.trim();
  if (!pattern) {
    return undefined;
  }
  const actions = PATH_RULE_SECTION_SET.has(section) && rule.actions && rule.actions.length > 0 ? [...new Set(rule.actions)] : undefined;
  const reason = rule.reason?.trim();
  return {
    pattern,
    ...(actions ? { actions } : {}),
    ...(reason ? { reason } : {}),
  };
}

function secretCommandRuleDiagnostic(
  section: WritableRuleSection,
  rule: GuardMeRule,
  source: PolicyWriteRuleSource,
): PolicyDiagnostic | undefined {
  if (!COMMAND_RULE_SECTION_SET.has(section)) {
    return undefined;
  }
  if (redactSensitiveText(rule.pattern) === rule.pattern) {
    return undefined;
  }
  return {
    severity: "error",
    code: "policyWrite.secretCommandRejected",
    message: "GuardMe refused to save a policy rule because the command contains secret-like values.",
    source,
    path: source.path,
  };
}

function isAllowDecision(decision: UserDecision): boolean {
  return decision.startsWith("allow-");
}

function isDenyDecision(decision: UserDecision): boolean {
  return decision.startsWith("deny-");
}

function policyPathForScope(scope: PolicyWriteScope, cwd: string, homeDir?: string): string {
  const paths = resolvePolicyConfigPaths(cwd, homeDir);
  if (scope === "session") {
    return paths.sessionPolicyPath ?? SESSION_MEMORY_PATH;
  }
  return scope === "global" ? paths.globalPolicyPath : paths.localPolicyPath;
}

const SESSION_MEMORY_PATH = "<session memory>";

export interface ApprovalRule {
  /** What a saved choice writes. */
  readonly pattern: string;
  readonly covers: string;
  /** True when the pattern is the literal request and could not be generalised. */
  readonly exact: boolean;
  readonly scopes: readonly ApprovalScope[];
  /** Rules for the other unapproved segments of the command; a saved allow writes them too. */
  readonly alsoAllows?: readonly string[];
}
export type ApprovalScope = "once" | "session" | "project" | "global";

export function commandApprovalPersistenceRefusal(request: PolicyRequest, decision: PolicyDecision): string | undefined {
  const patterns = [decision.suggestedCommandRule ?? request.command, ...(decision.additionalCommandRules ?? [])];
  for (const pattern of patterns) {
    if (!pattern || hasCommandGlob(pattern)) continue;
    const spelling = commandSeparatorSpelling(pattern);
    if (spelling !== spelling.replaceAll(/\s+/gu, " ")) {
      return "GuardMe cannot save this exact command without changing its spelling. Use allow once or add a faithful exact rule manually.";
    }
  }
  return undefined;
}

/** The rule an approval of this request saves, and the scopes it may be saved in. */
export function approvalRule(request: PolicyRequest, decision: PolicyDecision, projectTrusted: boolean): ApprovalRule {
  const saveScopes: readonly ApprovalScope[] = projectTrusted ? ["once", "session", "project", "global"] : ["once", "session", "global"];
  if (request.command) {
    const pattern = commandSeparatorSpelling(decision.suggestedCommandRule ?? request.command);
    const exact = !hasCommandGlob(pattern);
    // A command with secret-like values is never written to a policy file.
    const alsoAllows = (decision.additionalCommandRules ?? []).map(commandSeparatorSpelling);
    const secret = [pattern, ...alsoAllows].some((rule) => redactSensitiveText(rule) !== rule);
    return {
      pattern: redactSensitiveText(pattern),
      covers: exact ? "this exact command" : `every ${pattern.slice(0, -2)} command`,
      exact,
      scopes: secret || commandApprovalPersistenceRefusal(request, decision) ? ["once"] : saveScopes,
      ...(alsoAllows.length > 0 ? { alsoAllows: alsoAllows.map(redactSensitiveText) } : {}),
    };
  }
  const target = request.targets.find((candidate): candidate is PathTarget => candidate.kind === "path");
  const pattern = target ? pathRulePattern(target, decision.risk === "dangerous") : "";
  const exact = !pattern.endsWith("/**");
  return {
    pattern,
    covers: exact ? "this path" : `every path under ${pattern.slice(0, -3)}`,
    exact,
    scopes: target ? saveScopes : ["once"],
  };
}

// A file inside the project is saved as its directory, anything else as the exact path.
function pathRulePattern(target: PathTarget, exactOnly: boolean): string {
  const directory = target.isInsideProject && target.projectRelativePath ? posix.dirname(target.projectRelativePath.replaceAll("\\", "/")) : ".";
  return exactOnly || directory === "." ? target.raw : `${directory}/**`;
}

type DecisionRuleResult =
  | { readonly section: WritableRuleSection; readonly rule: GuardMeRule }
  | {
      readonly rejected: true;
      readonly code: string;
      readonly message: string;
      readonly reason: string;
    };

function ruleFromDecision(options: PersistUserDecisionRuleOptions, command: string | undefined): DecisionRuleResult | undefined {
  const allow = isAllowDecision(options.decision);
  const deny = isDenyDecision(options.decision);
  if (!allow && !deny) {
    return undefined;
  }

  const reason = options.reason ?? `Saved from GuardMe approval decision '${options.decision}'.`;
  if (command) {
    const commandPattern = commandSeparatorSpelling(command);
    if (redactSensitiveText(commandPattern) !== commandPattern) {
      return {
        rejected: true,
        code: "policyWrite.secretCommandRejected",
        message: "GuardMe refused to save a policy rule because the command contains secret-like values.",
        reason: "Command contains secret-like values; use allow once or add a sanitized policy rule manually.",
      };
    }
    return {
      section: allow ? "allowCommands" : "denyCommands",
      rule: {
        pattern: commandPattern,
        reason,
      },
    };
  }

  const pathTarget = options.request.targets.find((target): target is PathTarget => target.kind === "path");
  if (!pathTarget) {
    return undefined;
  }

  return {
    section: allow ? "allowPaths" : "denyPaths",
    rule: {
      pattern: pathRulePattern(pathTarget, options.exactPath === true),
      actions: [options.request.action],
      reason,
    },
  };
}

function appendRule(
  config: GuardMePolicyConfig,
  section: WritableRuleSection,
  rule: GuardMeRule,
): GuardMePolicyConfig {
  const existingRules = config[section];
  const exists = existingRules.some((existing) => ruleKey(existing) === ruleKey(rule));
  if (exists) {
    return config;
  }
  return {
    ...config,
    [section]: [...existingRules, rule],
  };
}

function ruleKey(rule: GuardMeRule): string {
  return `${rule.pattern}\u0000${[...(rule.actions ?? [])].sort(comparePolicyActionOrder).join(",")}\u0000${rule.reason ?? ""}`;
}

function comparePolicyActionOrder(left: PolicyAction, right: PolicyAction): number {
  return (POLICY_ACTION_ORDER.get(left) ?? Number.MAX_SAFE_INTEGER) - (POLICY_ACTION_ORDER.get(right) ?? Number.MAX_SAFE_INTEGER);
}

function quoteYaml(value: string): string {
  return JSON.stringify(value);
}

function assertNoSecretCommandRules(config: GuardMePolicyConfig): void {
  for (const section of COMMAND_RULE_SECTIONS) {
    const rule = config[section].find((candidate) => redactSensitiveText(candidate.pattern) !== candidate.pattern);
    if (rule) {
      throw new Error(`GuardMe refused to write ${section} rule '${redactSensitiveText(rule.pattern)}' because it contains secret-like values.`);
    }
  }
}

async function writePolicyTextAtomically(
  path: string,
  text: string,
  options: Omit<PolicyWriteTargetValidationOptions, "path">,
): Promise<void> {
  const directory = dirname(path);
  await mkdir(directory, { recursive: true });
  const safety = await validatePolicyWriteTarget({ ...options, path });
  if (!safety.safe) {
    throw new Error(safety.reason ?? "Unsafe GuardMe policy write target.");
  }
  await writeTextAtomically(path, text, ".guardme");
  // A saved project rule must not show up in git status, unless the project
  // chose to commit its policy. The repository's root .gitignore is not touched.
  if (options.scope === "local" && (await gitLsFiles(directory, basename(path))).length === 0) {
    await ensureGitIgnoreEntries(directory, [".gitignore", basename(path)]);
  }
}

