import { createHash } from "node:crypto";
import { basename, isAbsolute, relative, resolve } from "node:path";

import type { MergedGuardMePolicyConfig, SourcedGuardMePathRule, SourcedGuardMeRule } from "../config/merge-policy.ts";
import {
  PATH_POLICY_ACTIONS,
  type MatchedRule,
  type PathPolicyAction,
  type PathTarget,
  type PolicyAction,
  type PolicyDecision,
  type PolicyReasonCode,
  type PolicyRequest,
  type RiskLevel,
  type TrackedPath,
  USER_DECISIONS,
} from "./action.ts";
import {
  commandRuleMatchCandidates,
  commandSegmentRuleMatchCandidates,
  detectLocalScriptExecutions,
  extractExecutableCommandSegments,
  type CommandClassification,
  type CommandPathAccess,
  type ExecutableCommandSegment,
  classifyShellCommand,
  isEnvAssignment,
  isNullOutputSink,
  segmentRunsCodeFromInput,
  tokenizeShellCommand,
  withoutOutputRedirections,
} from "./commands.ts";
import { type MappedPathTarget, type NormalizedPolicyPath, isAnchoredPolicyPathPattern, isPathInside, isProcessEnvironmentPath, isProcessEnvironmentSearchRoot, matchPolicyPathPattern, stripPiPathPrefix, toPosixPath } from "./paths.ts";
import { isHarmlessShellSegment } from "./harmless-segments.ts";
import { protectedRuleUnderRoot, requiresProtectedSearchChecks } from "./recursive-search.ts";
import { redactSensitiveText } from "./redact.ts";
import { containsCredentialKeyword, isProtectedEnvFileSegment } from "./sensitive-paths.ts";

export interface EvaluatePolicyRequestOptions {
  readonly policy: MergedGuardMePolicyConfig;
  readonly request: PolicyRequest;
  readonly commandClassification?: CommandClassification;
  /** The caller maps possible inputs and outputs to the same action (e.g. interpreter analysis). */
  readonly coarsePathActions?: boolean;
  readonly warnedFingerprints?: ReadonlySet<string>;
}

const PATH_MUTATION_ACTIONS = new Set<PolicyAction>(["write", "edit", "delete", "move", "rename"]);
const DELETE_LIKE_ACTIONS = new Set<PolicyAction>(["delete", "move", "rename"]);
const DEFAULT_ALLOWED_PROJECT_ACTIONS = new Set<PolicyAction>(["read", "list", "write", "edit"]);
const PATH_RULE_ACTIONS = new Set<PolicyAction>(PATH_POLICY_ACTIONS);
const AGENT_AUTO_APPROVAL_DENIED_RULE_CATEGORIES: ReadonlySet<MatchedRule["category"]> = new Set([
  "denyPaths",
  "zeroAccessPaths",
  "readOnlyPaths",
  "noDeletePaths",
  "denyCommands",
  "protectedCredentialPaths",
  "hardDeny",
]);
const AGENT_AUTO_APPROVAL_DENIED_REASON_CODES: ReadonlySet<string> = new Set([
  "hard-denied-command",
  "path-protected",
  "outside-project-path",
]);

// How an agent asks the user: the identical retry opens the approval prompt.
// Agents told to "ask the user" handed off instead and never reached it.
export const ASK_BY_RETRY =
  "To ask the user, retry this exact call unchanged: GuardMe then opens its approval prompt where one can be shown. Only when the retry is refused, ask the user for a narrow allowCommands rule.";

export function evaluatePolicyRequest(options: EvaluatePolicyRequestOptions): PolicyDecision {
  const { policy, request } = options;
  const command = options.commandClassification ?? (request.command ? classifyShellCommand(request.command) : undefined);
  const normalizedPaths = normalizedRequestPaths(request, command);
  const directPaths = normalizedPaths.filter((path) => !path.discovery);
  const discoveryPaths = normalizedPaths.filter((path) => path.discovery);

  const coarse = options.coarsePathActions === true;
  const denial = processEnvironmentDenial(request, normalizedPaths, command, coarse)
    ?? explicitDenial(policy, request, directPaths, command)
    ?? pathIdentityDenial(request, normalizedPaths, command, coarse);
  if (denial) return denial;

  // Pattern-only discovery targets can trigger protections but never grant access.
  const concretePaths = normalizedPaths.filter((path) => path.identityVerified);
  const outsidePathDenial = firstOutsidePathDefaultDenial(policy, request, concretePaths);
  if (outsidePathDenial) {
    return outsidePathDenial;
  }

  const discoveryDecision = discoveryTraversalDecision(policy, request, discoveryPaths, options.warnedFingerprints);
  if (discoveryDecision) {
    return discoveryDecision;
  }

  const searchDecision = recursiveSearchDecision(policy, request, directPaths, options.warnedFingerprints);
  if (searchDecision) {
    return searchDecision;
  }

  if (request.command) {
    return evaluateCommandSegments(policy, request, command, options.warnedFingerprints);
  }

  if (concretePaths.length > 0) {
    return evaluatePathDefaultsAndAllows(policy, request, concretePaths, options.warnedFingerprints);
  }

  return allowDecision(request, "No GuardMe deny rule matched this request.", []);
}

function explicitDenial(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
): PolicyDecision | undefined {
  if (command?.hardDenied) {
    return denyDecision(request, "hard-denied", command.reason, [hardDenyMatchedRule(command)], true, request.reasonCode ?? "hard-denied-command");
  }

  const commandDeny = request.command ? firstMatchingCommandRule(policy.denyCommands, request.command) : undefined;
  if (commandDeny) {
    return denyDecision(request, "medium", commandDeny.reason ?? `Command denied by ${commandDeny.source.kind} policy.`, [matchedRule(commandDeny)], false);
  }

  const credential = firstCredentialLikePathDenial(policy, paths, request.action);
  if (credential) return denyDecision(request, "hard-denied", credential.reason, [credential.matchedRule], true);

  const hardPath = firstHardPathDenial(policy, paths, request.action);
  if (hardPath) return denyDecision(request, "hard-denied", hardPath.reason, [matchedRule(hardPath.rule)], true);

  const pathDeny = firstMatchingPathRule(policy.denyPaths, paths, request.action);
  if (pathDeny) {
    return denyDecision(request, "medium", pathDeny.reason ?? `Path denied by ${pathDeny.source.kind} policy.`, [matchedRule(pathDeny)], false);
  }
  return undefined;
}

/**
 * Decision for a finding from interpreter script inspection: `hard` findings
 * (environment dumps, credential-store paths) deny outright; `dangerous`
 * ones (computed commands, decode-then-execute, .env references) take the
 * usual coaching and approval path.
 */
export function scriptFindingDecision(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  severity: "hard" | "dangerous",
  reason: string,
  marker: string,
  warnedFingerprints?: ReadonlySet<string>,
): PolicyDecision {
  // A reviewed exact allow rule for the invocation is the user's sign-off on dangerous findings.
  const signOff = severity === "dangerous" && request.command ? firstMatchingExactWholeCommandAllowRule(policy.allowCommands, request.command) : undefined;
  if (signOff) {
    return allowDecision(request, "Interpreter script approved by an exact allowCommands rule.", [matchedRule(signOff)]);
  }
  const rule: MatchedRule = {
    category: "hardDeny",
    source: { kind: "builtin", label: "interpreter script inspection" },
    pattern: marker,
    actions: [request.action],
    reason,
  };
  return severity === "hard"
    ? denyDecision(request, "hard-denied", reason, [rule], true, "script-content-denied")
    : dangerousDecision(request, reason, [rule], warnedFingerprints, "script-content-denied");
}

export function isAgentAutomaticApprovalEligible(decision: PolicyDecision): boolean {
  return (
    decision.outcome === "needs-user-decision" &&
    decision.risk !== "hard-denied" &&
    !decision.matchedRules.some((rule) => AGENT_AUTO_APPROVAL_DENIED_RULE_CATEGORIES.has(rule.category)) &&
    !(decision.reasonCode && AGENT_AUTO_APPROVAL_DENIED_REASON_CODES.has(decision.reasonCode))
  );
}

// Fingerprints hash the raw request: only the opaque SHA-256 is persisted,
// and hashing redacted text would let commands differing only in a secret
// value share one fingerprint (and so share one warned-once approval).
export function createPolicyFingerprint(request: PolicyRequest): string {
  const payload = {
    action: request.action,
    command: request.command ?? "",
    fingerprintSeed: request.fingerprintSeed,
    reasonCode: request.reasonCode,
    targets: request.targets.map((target) => {
      if (target.kind === "path") {
        return { kind: target.kind, path: target.canonicalPath ?? target.absolutePath ?? target.raw };
      }
      return { kind: target.kind, value: target.raw };
    }),
  };
  return `sha256:${createHash("sha256").update(JSON.stringify(payload)).digest("hex")}`;
}

interface CommandSegmentFailure {
  readonly kind: "dangerous" | "policy-missing" | "low-risk";
  readonly segment: ExecutableCommandSegment;
  readonly request: PolicyRequest;
  readonly reason: string;
  readonly matchedRules: readonly MatchedRule[];
  readonly risk: RiskLevel;
}

function evaluateCommandSegments(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  command: CommandClassification | undefined,
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision {
  const commandText = request.command ?? "";
  const wholeCommandAllow = firstMatchingExactWholeCommandAllowRule(policy.allowCommands, commandText);
  if (wholeCommandAllow) {
    return allowDecision(request, wholeCommandAllow.reason ?? `Command allowed exactly by ${wholeCommandAllow.source.kind} policy.`, [matchedRule(wholeCommandAllow)]);
  }

  const segments = extractExecutableCommandSegments(commandText);
  if (segments.length === 0) {
    return allowDecision(request, "No executable shell segment was found.", []);
  }

  const result = collectCommandSegmentEvaluations(policy, request, command, segments);
  if (result.failures.length === 0) {
    return allowDecision(request, commandSegmentsAllowedReason(segments, commandText), dedupeMatchedRules(result.matchedAllows));
  }

  return commandSegmentFailureDecision(request, result.failures, warnedFingerprints);
}

interface CommandSegmentEvaluationResult {
  readonly failures: readonly CommandSegmentFailure[];
  readonly matchedAllows: readonly MatchedRule[];
}

interface CommandSegmentEvaluation {
  readonly failure?: CommandSegmentFailure;
  readonly matchedAllow?: MatchedRule;
  readonly allowedSegment?: string;
}

function collectCommandSegmentEvaluations(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  command: CommandClassification | undefined,
  segments: readonly ExecutableCommandSegment[],
): CommandSegmentEvaluationResult {
  const failures: CommandSegmentFailure[] = [];
  const matchedAllows: MatchedRule[] = [];
  const allowedSegments: string[] = [];
  for (const segment of segments) {
    const evaluation = evaluateCommandSegment(policy, request, command, segment, allowedSegments, failures.length);
    if (evaluation.failure) {
      failures.push(evaluation.failure);
      continue;
    }
    if (evaluation.matchedAllow) {
      matchedAllows.push(evaluation.matchedAllow);
    }
    if (evaluation.allowedSegment) {
      allowedSegments.push(evaluation.allowedSegment);
    }
  }
  return { failures, matchedAllows };
}

function evaluateCommandSegment(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  command: CommandClassification | undefined,
  segment: ExecutableCommandSegment,
  allowedSegments: readonly string[],
  failureIndex: number,
): CommandSegmentEvaluation {
  const exactAllow = firstMatchingExactSegmentCommandRule(policy.allowCommands, segment);
  const wildcardOrExactAllow = firstMatchingSegmentCommandRule(policy.allowCommands, segment);
  const trackedRemoval = trackedRemovalTarget(segment, request.trackedPaths);
  const runnerVariable = runnerVariableAssignment(segment);
  const codeFromInput = segmentRunsCodeFromInput(segment.normalizedText, request.command ?? "");
  const builtinReason = builtinApprovalReason(trackedRemoval, runnerVariable, codeFromInput) ?? rewrittenScriptReason(segment, command, request);
  if (!exactAllow && builtinReason) {
    return { failure: builtinApprovalFailure(request, segment, builtinReason, failureIndex) };
  }
  const projectScopedDelete = isUnattendedPathMutation(segment, request, policy);
  const dangerousRule = firstMatchingSegmentCommandRule(policy.dangerousCommands, segment);
  const segmentRequiresExact = commandSegmentRequiresExactAllow(segment, Boolean(request.requiresExactCommandAllow), projectScopedDelete);

  if (!exactAllow && !dangerousRule && isHarmlessReadOnlySegment(segment, command, request)) {
    const wildcardAllow = request.requiresExactCommandAllow ? undefined : wildcardOrExactAllow;
    return { matchedAllow: wildcardAllow ? matchedRule(wildcardAllow) : HARMLESS_SHELL_SEGMENT_RULE, allowedSegment: segment.normalizedText };
  }

  if (request.requiresExactCommandAllow && !exactAllow && !dangerousRule && isUnresolvedMetadataTest(segment)) {
    return { failure: lowRiskSegmentFailure(request, segment, failureIndex) };
  }

  if (segmentRequiresApproval(segment, dangerousRule, segmentRequiresExact, exactAllow, projectScopedDelete)) {
    return { failure: dangerousSegmentFailure(request, segment, dangerousRule, command, segmentRequiresExact, failureIndex) };
  }

  const compatibleAllow = request.requiresExactCommandAllow ? exactAllow : wildcardOrExactAllow;
  if (compatibleAllow) {
    return { matchedAllow: matchedRule(compatibleAllow), allowedSegment: segment.normalizedText };
  }

  if (!request.requiresExactCommandAllow && isNativeExecutableSegment(segment, request.nativeExecutables)) {
    return { matchedAllow: NATIVE_EXECUTABLE_RULE, allowedSegment: segment.normalizedText };
  }

  return { failure: policyMissingSegmentFailure(request, segment, allowedSegments) };
}

function isHarmlessReadOnlySegment(segment: ExecutableCommandSegment, command: CommandClassification | undefined, request: PolicyRequest): boolean {
  const resolveAllowedPath = (rawPath: string): string | undefined => allowedRootRelativePath(request, rawPath);
  if (!commandWritesPaths(command)) {
    return isHarmlessShellSegment(segment, resolveAllowedPath);
  }
  // `./run.sh > "$TMPDIR/run.log" 2>&1`: when every write lands inside the
  // project or the session TMPDIR, the segment is judged with its redirects removed.
  const accesses = [...(command?.pathAccesses ?? []), ...segment.classification.pathAccesses];
  if (!accesses.every((access) => access.action === "read" || access.action === "list" || isNullOutputAccess(access) || isAllowedRootWrite(request, access.rawPath))) {
    return false;
  }
  const withoutRedirects = extractExecutableCommandSegments(withoutOutputRedirections(segment.normalizedText));
  return withoutRedirects.length > 0 && withoutRedirects.every((part) => isHarmlessShellSegment(part, resolveAllowedPath));
}

function isAllowedRootWrite(request: PolicyRequest, rawPath: string): boolean {
  if (rawPath === "" || rawPath.startsWith("~") || hasUnresolvedShellReference(rawPath) || COMMAND_GLOB_CHARACTERS.test(rawPath)) {
    return false;
  }
  const relativePath = allowedRootRelativePath(request, rawPath);
  return relativePath !== undefined && relativePath !== "." && relativePath !== ".git" && !relativePath.startsWith(".git/");
}

function builtinApprovalReason(trackedRemoval: string | undefined, runnerVariable: string | undefined, codeFromInput: boolean): string | undefined {
  if (trackedRemoval) {
    return `Removing '${redactSensitiveText(trackedRemoval)}' would delete files git tracks in this project.`;
  }
  if (runnerVariable) {
    return `Setting ${runnerVariable} can redirect which programs later segments run, or how they load.`;
  }
  // `curl x | python3 -`: the program text arrives at run time, so neither policy nor script inspection sees it.
  return codeFromInput ? "It runs code read from a pipe or redirect, which GuardMe cannot inspect before it runs." : undefined;
}

// `printf ... > run.sh; ./run.sh`: script inspection reads run.sh before this command rewrites it.
// Compares lexical paths only; it does not follow symlinks or track directory renames.
function rewrittenScriptReason(segment: ExecutableCommandSegment, command: CommandClassification | undefined, request: PolicyRequest): string | undefined {
  const base = request.shellDirectory ?? request.cwd;
  const written = new Set((command?.pathAccesses ?? [])
    .filter((access) => access.action !== "read" && access.action !== "list")
    .map((access) => resolve(base, access.rawPath)));
  if (written.size === 0) {
    return undefined;
  }
  const script = detectLocalScriptExecutions(segment.normalizedText).find((execution) => written.has(resolve(base, execution.rawPath)));
  return script ? `This command also writes '${redactSensitiveText(script.rawPath)}', so GuardMe cannot inspect what the script will run.` : undefined;
}

const HARMLESS_SHELL_SEGMENT_RULE: MatchedRule = {
  category: "defaultProjectPolicy",
  source: { kind: "builtin", label: "harmless shell built-in or project script" },
  actions: ["shell"],
  reason: "set with arguments, echo/printf without a file redirect, test on project paths, cd into the project, and in-project script runs need no allow rule.",
};

// `printf x &> out` keeps its redirect only in the whole-command
// classification, so any real file write keeps every segment on the normal path.
function commandWritesPaths(command: CommandClassification | undefined): boolean {
  return command?.pathAccesses.some((access) => access.action !== "read" && access.action !== "list" && !isNullOutputAccess(access)) ?? false;
}

function isNullOutputAccess(access: CommandPathAccess): boolean {
  return access.action === "write" && isNullOutputSink(access.rawPath);
}

// The request-wide gate must prove all mappings for an operand agree before
// any segment can use its path relative to the project or session TMPDIR.
function mappedOperand(request: PolicyRequest, rawPath: string): NormalizedPolicyPath | undefined {
  const target = request.targets.find((candidate): candidate is PathTarget => candidate.kind === "path" && !candidate.discovery && candidate.raw === rawPath);
  const path = target && normalizedPathFromTarget(target, request.cwd);
  return path?.identityVerified ? path : undefined;
}

function allowedRootRelativePath(request: PolicyRequest, rawPath: string): string | undefined {
  const path = mappedOperand(request, rawPath);
  if (!path) return undefined;
  if (path.isInsideProject) {
    return path.projectRelativePath;
  }
  const scratchRoot = request.scratchRoots?.find((root) => isPathInside(root, path.canonicalPath));
  return scratchRoot ? toPosixPath(relative(scratchRoot, path.canonicalPath) || ".") : undefined;
}

// `test -x "$script"` with a variable GuardMe could not resolve only reads
// metadata, so inside an inspected script it asks at low risk (the dialog
// starts on "Allow once") instead of dangerous. Command substitution in the
// operand, binary operators and compound expressions keep the normal path.
const METADATA_TEST_OPERATORS: ReadonlySet<string> = new Set([
  "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-L", "-N", "-O", "-G", "-p", "-r", "-s", "-S", "-u", "-w", "-x",
]);
// Test command name to its closing bracket; `test` has none.
const TEST_COMMAND_CLOSERS: ReadonlyMap<string, string | undefined> = new Map([["test", undefined], ["[", "]"], ["[[", "]]"]]);
function isPlainVariableOperand(operand: string): boolean {
  if (!operand.includes("$") || operand.includes("`")) {
    return false;
  }
  const literalParts = operand.replace(/\$(?:[A-Za-z_]\w*|\{[A-Za-z_]\w*\})/gu, "");
  return !literalParts.includes("$");
}

function isUnresolvedMetadataTest(segment: ExecutableCommandSegment): boolean {
  if (segment.hardDenied || segment.dangerous || segment.credentialAccess) {
    return false;
  }
  const [name = "", ...args] = tokenizeShellCommand(segment.normalizedText);
  if (!TEST_COMMAND_CLOSERS.has(name)) {
    return false;
  }
  const closing = TEST_COMMAND_CLOSERS.get(name);
  if (closing && args.at(-1) !== closing) {
    return false;
  }
  const expression = closing ? args.slice(0, -1) : args;
  const [operator = "", operand = "", ...rest] = expression[0] === "!" ? expression.slice(1) : expression;
  return rest.length === 0 && METADATA_TEST_OPERATORS.has(operator) && isPlainVariableOperand(operand);
}

function lowRiskSegmentFailure(request: PolicyRequest, segment: ExecutableCommandSegment, failureIndex: number): CommandSegmentFailure {
  const prefix = failureIndex === 0 ? "" : "Another ";
  return {
    kind: "low-risk",
    segment,
    request: commandSegmentPolicyRequest(request, segment),
    reason: `${prefix}Shell segment '${redactSensitiveText(segment.normalizedText)}' tests a path GuardMe could not resolve. It only reads file metadata.`,
    matchedRules: [commandDefaultDenyRule(segment)],
    risk: "low",
  };
}

// Running a binary the agent built (./target/debug/app, $TMPDIR/target/...)
// grants nothing `cargo run`, `cargo test` or `go run` do not already grant
// unattended, so a native executable (ELF, Mach-O, PE) under the project or the
// session TMPDIR runs without an allow rule. Ceiling: any native binary placed
// there runs, built or downloaded; it is never content-inspected, deny rules
// and dangerous checks on the segment still apply, scripts keep script
// inspection, and binaries elsewhere still need an allowCommands rule.
const NATIVE_EXECUTABLE_RULE: MatchedRule = {
  category: "defaultProjectPolicy",
  source: { kind: "builtin", label: "native executable in project or TMPDIR" },
  actions: ["shell"],
  reason: "Native binaries built inside the project or the session TMPDIR run like `cargo run`.",
};

function isNativeExecutableSegment(segment: ExecutableCommandSegment, nativeExecutables: readonly string[] | undefined): boolean {
  if (!nativeExecutables || nativeExecutables.length === 0 || segment.dangerous || segment.hardDenied) {
    return false;
  }
  const token = tokenizeShellCommand(segment.normalizedText).find((word) => !isEnvAssignment(word));
  return token !== undefined && nativeExecutables.includes(token);
}

// `export NAME=value` is harmless except for names that change which program
// later segments run or what it loads. The denyCommands defaults catch these
// names only as the first export argument; this catches any position and the
// rest of the list. Prefix assignments (`PATH=$PWD/node_modules/.bin:$PATH npm
// test`) stay allowed: they reach one command whose own rule still applies.
const RUNNER_VARIABLES: ReadonlySet<string> = new Set([
  "PATH", "BASH_ENV", "ENV", "SHELLOPTS", "PROMPT_COMMAND",
  "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
  "NODE_OPTIONS", "PERL5OPT", "RUBYOPT", "PYTHONSTARTUP", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
  "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS",
  "RUSTC_WRAPPER",
]);

function runnerVariableAssignment(segment: ExecutableCommandSegment): string | undefined {
  const words = tokenizeShellCommand(segment.normalizedText);
  const commandIndex = words.findIndex((token) => !isEnvAssignment(token));
  if (commandIndex < 0 || words[commandIndex] !== "export") {
    return undefined;
  }
  const names = words.slice(commandIndex + 1).filter(isEnvAssignment).map((token) => token.slice(0, token.indexOf("=")));
  return names.find((name) => RUNNER_VARIABLES.has(name) || name.startsWith("DYLD_"));
}

const RECURSIVE_LONG_FLAG = "--recursive";

/**
 * The first git-tracked target a recursive removal would take out of the
 * project: `rm -r`/`rm -rf` of a tracked file or directory, `rmdir`, or `mv`
 * of a directory holding tracked files. Plain `rm file` and file renames stay
 * unattended; git can restore them and they are routine edits.
 */
function trackedRemovalTarget(segment: ExecutableCommandSegment, trackedPaths: readonly TrackedPath[] | undefined): string | undefined {
  if (!trackedPaths || trackedPaths.length === 0 || !UNATTENDED_REMOVAL_ACTIONS.has(segment.action)) {
    return undefined;
  }
  const tokens = tokenizeShellCommand(segment.normalizedText).filter((token) => !isEnvAssignment(token));
  const executable = basename(tokens[0] ?? "");
  const tracked = trackedPaths.filter((path) => segment.targetPaths.includes(path.raw));
  if (executable === "rm") {
    return hasRecursiveFlag(tokens.slice(1)) ? tracked[0]?.raw : undefined;
  }
  if (executable === "rmdir") {
    return tracked[0]?.raw;
  }
  if (executable === "mv") {
    const sources = new Set(segment.targetPaths.slice(0, -1));
    return tracked.find((path) => path.tree && sources.has(path.raw))?.raw;
  }
  return undefined;
}

function hasRecursiveFlag(args: readonly string[]): boolean {
  const options = args.slice(0, args.includes("--") ? args.indexOf("--") : args.length);
  return options.some((arg) => arg === RECURSIVE_LONG_FLAG || (/^-[^-]/u.test(arg) && /[rR]/u.test(arg)));
}

function builtinApprovalFailure(request: PolicyRequest, segment: ExecutableCommandSegment, reason: string, failureIndex: number): CommandSegmentFailure {
  const prefix = failureIndex === 0 ? "" : "Another ";
  return {
    kind: "dangerous",
    segment,
    request: commandSegmentPolicyRequest(request, segment),
    reason: `${prefix}Shell segment '${redactSensitiveText(segment.normalizedText)}' requires an exact allowCommands rule or user approval. ${reason}`,
    matchedRules: [{ category: "dangerousCommands", source: { kind: "builtin", label: "command classifier" }, pattern: segment.normalizedText, actions: [segment.action], reason }],
    risk: "dangerous",
  };
}

function segmentRequiresApproval(
  segment: ExecutableCommandSegment,
  dangerousRule: SourcedGuardMeRule | undefined,
  segmentRequiresExact: boolean,
  exactAllow: SourcedGuardMeRule | undefined,
  projectScopedDelete: boolean,
): boolean {
  return !exactAllow && ((segment.dangerous && !projectScopedDelete) || Boolean(dangerousRule) || segmentRequiresExact);
}

const UNATTENDED_REMOVAL_COMMANDS: ReadonlySet<string> = new Set(["rm", "rmdir", "mv"]);
const UNATTENDED_REMOVAL_ACTIONS: ReadonlySet<PolicyAction> = new Set(["delete", "move", "rename"]);
const UNATTENDED_WRITE_ACTIONS: ReadonlySet<PolicyAction> = new Set(["write", "edit"]);
const COMMAND_GLOB_CHARACTERS = /[*?[\]{}]/u;

// Path mutations on concrete targets do not need an exact allow rule or
// approval when every target is inside the project or under an allowPaths rule
// that grants the action (the temp directories by default): the targets
// already passed the path protections (.env, .git, credential paths,
// noDeletePaths, protected descendants), and agents must be able to write,
// remove or rename their own files without a human. Removals are limited to
// rm/rmdir/mv; writes and edits (redirections, tee, cp, sed -i) qualify with
// any command because only the outside-ish target heuristic marked them
// dangerous. The project root, globs, shell variables, ~, other outside paths
// and every other delete-capable command (find -delete, rsync --delete, git
// clean) keep the approval path, and so does any dangerousCommands rule a
// policy declares (the built-in defaults no longer carry one for rm -rf).
// Recursive deletes of untracked output (target/, node_modules/) are covered;
// a recursive removal of git-tracked paths asks first (trackedRemovalTarget).
function isUnattendedPathMutation(
  segment: ExecutableCommandSegment,
  request: PolicyRequest,
  policy: MergedGuardMePolicyConfig,
): boolean {
  if (segment.hardDenied || segment.targetPaths.length === 0) {
    return false;
  }
  if (UNATTENDED_REMOVAL_ACTIONS.has(segment.action)) {
    const executable = basename(segment.normalizedText.split(" ")[0] ?? "");
    if (!UNATTENDED_REMOVAL_COMMANDS.has(executable)) {
      return false;
    }
  } else if (!UNATTENDED_WRITE_ACTIONS.has(segment.action)) {
    return false;
  }
  return segment.targetPaths.every((raw) => isUnattendedTarget(segment, raw, request, policy));
}

// Each path is judged by its own access: the read source of `cat /etc/hosts >
// /tmp/out` is a system read, only the redirect target is a write.
function isUnattendedTarget(
  segment: ExecutableCommandSegment,
  raw: string,
  request: PolicyRequest,
  policy: MergedGuardMePolicyConfig,
): boolean {
  const path = mappedOperand(request, raw);
  if (!path) return false;
  const accessActions = segment.classification.pathAccesses.filter((access) => access.rawPath === raw).map((access) => access.action);
  const actions = accessActions.length > 0 ? accessActions : [segment.action];
  if (actions.every((action) => action === "read" || action === "list")) {
    return true;
  }
  if (raw === "" || raw.startsWith("~") || raw.includes("$")) {
    return false;
  }
  if (hasPathPattern(raw)) return false;
  if (path.isInsideProject) {
    return path.projectRelativePath !== undefined && path.projectRelativePath !== "."
      && (!needsTrackingCheck(segment, raw) || matchesTrackedOperand(path, request.cwd));
  }
  return actions.every((action) => action === "read" || action === "list" || firstPathAllow(policy, path, action) !== undefined);
}

function needsTrackingCheck(segment: ExecutableCommandSegment, raw: string): boolean {
  const tokens = tokenizeShellCommand(segment.normalizedText).filter((token) => !isEnvAssignment(token));
  switch (basename(tokens[0] ?? "")) {
    case "rm": return hasRecursiveFlag(tokens.slice(1));
    case "rmdir": return true;
    case "mv": return segment.targetPaths.slice(0, -1).includes(raw);
    default: return false;
  }
}

function matchesTrackedOperand(path: NormalizedPolicyPath, cwd: string): boolean {
  // Match the exact project-relative identity the existing Git probe checks.
  const lexical = resolve(cwd, path.rawPath);
  const entry = path.finalSymlinkPath ?? path.canonicalPath;
  return isPathInside(cwd, lexical) && relative(cwd, lexical) === relative(path.projectRoot, entry);
}

function dangerousSegmentFailure(
  request: PolicyRequest,
  segment: ExecutableCommandSegment,
  dangerousRule: SourcedGuardMeRule | undefined,
  command: CommandClassification | undefined,
  segmentRequiresExact: boolean,
  failureIndex: number,
): CommandSegmentFailure {
  return {
    kind: "dangerous",
    segment,
    request: commandSegmentPolicyRequest(request, segment),
    reason: commandSegmentDangerousReason(segment, dangerousRule, command, failureIndex),
    matchedRules: dangerousSegmentMatchedRules(segment, dangerousRule, segmentRequiresExact),
    risk: "dangerous",
  };
}

function dangerousSegmentMatchedRules(
  segment: ExecutableCommandSegment,
  dangerousRule: SourcedGuardMeRule | undefined,
  segmentRequiresExact: boolean,
): readonly MatchedRule[] {
  return [
    ...(dangerousRule ? [matchedRule(dangerousRule)] : []),
    ...(segment.dangerous ? [hardDenyMatchedRule(segment.classification, "dangerousCommands")] : []),
    ...(segmentRequiresExact && !segment.dangerous && !dangerousRule ? [commandSegmentExactAllowRequiredRule(segment)] : []),
  ];
}

function policyMissingSegmentFailure(
  request: PolicyRequest,
  segment: ExecutableCommandSegment,
  allowedSegments: readonly string[],
): CommandSegmentFailure {
  return {
    kind: "policy-missing",
    segment,
    request: commandSegmentPolicyRequest(request, segment),
    reason: commandSegmentPolicyMissingReason(segment, allowedSegments),
    matchedRules: [commandDefaultDenyRule(segment)],
    risk: segment.risk === "dangerous" ? "dangerous" : "medium",
  };
}

function commandSegmentsAllowedReason(segments: readonly ExecutableCommandSegment[], commandText: string): string {
  if (segments.length === 1) {
    return `Shell segment '${redactSensitiveText(segments[0]?.normalizedText ?? commandText)}' is allowed by GuardMe command policy.`;
  }
  return `All ${segments.length} shell command segments are allowed by GuardMe command policy.`;
}

// One approval answers the whole call: `timeout 30 tool` fails as the wrapper
// and as the wrapped command, and a saved allow writes a rule for each segment
// the prompt lists. A dangerous segment keeps its own prompt and reason.
function commandSegmentFailureDecision(
  request: PolicyRequest,
  failures: readonly CommandSegmentFailure[],
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision {
  const selectedFailure = selectHighestRiskSegmentFailure(failures);
  const reason = appendAdditionalFailureSummary(selectedFailure.reason, selectedFailure, failures);
  const decision = segmentFailureDecision(request, selectedFailure, reason, warnedFingerprints);
  const additionalCommandRules = uniqueStrings(
    failures
      .filter((failure) => failure !== selectedFailure)
      .slice(0, MAX_LISTED_ADDITIONAL_FAILURES)
      .filter((failure) => failure.kind === "policy-missing" && failure.risk !== "dangerous")
      .map((failure) => segmentFailureDecision(request, failure, failure.reason, undefined).suggestedCommandRule)
      .filter((rule): rule is string => rule !== undefined && rule !== decision.suggestedCommandRule),
  );
  return additionalCommandRules.length > 0 ? { ...decision, additionalCommandRules } : decision;
}

const MAX_LISTED_ADDITIONAL_FAILURES = 3;

function segmentFailureDecision(
  request: PolicyRequest,
  selectedFailure: CommandSegmentFailure,
  reason: string,
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision {
  if (selectedFailure.kind === "low-risk") {
    return coachableDecision({
      request: { ...selectedFailure.request, policyMissingReason: reason },
      risk: "low",
      reason,
      matchedRules: selectedFailure.matchedRules,
      warnedFingerprints,
      reasonCode: request.reasonCode ?? "policy-missing-command",
      guidance: request.policyMissingGuidance ?? "Use a literal project path, or ask the user to allow this check once.",
      recommendation: "Allow once if the tested path is expected.",
    });
  }
  if (selectedFailure.kind === "dangerous") {
    return dangerousDecision(
      { ...selectedFailure.request, policyMissingReason: reason },
      reason,
      selectedFailure.matchedRules,
      warnedFingerprints,
      request.reasonCode ?? "dangerous-command",
    );
  }
  return policyMissingCommandDecision(
    { ...selectedFailure.request, policyMissingReason: reason },
    selectedFailure.segment.classification,
    warnedFingerprints,
  );
}

function evaluatePathDefaultsAndAllows(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  normalizedPaths: readonly NormalizedPolicyPath[],
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision {
  const explicitAllows = normalizedPaths.map((path) => firstPathAllow(policy, path, request.action));
  if (explicitAllows.every(Boolean)) {
    return allowDecision(
      request,
      `Path ${request.action} allowed by explicit GuardMe policy.`,
      explicitAllows.filter((rule): rule is SourcedGuardMePathRule => Boolean(rule)).map(matchedRule),
    );
  }

  const allInsideProject = normalizedPaths.every((path) => path.isInsideProject);
  if (allInsideProject && DEFAULT_ALLOWED_PROJECT_ACTIONS.has(request.action)) {
    return allowDecision(request, `Inside-project ${request.action} is allowed by default project policy.`, [
      {
        category: "defaultProjectPolicy",
        source: { kind: "default", label: "built-in project default" },
        actions: [request.action],
        reason: "Reads/lists/writes/edits inside ctx.cwd are allowed unless denied or protected.",
      },
    ]);
  }

  if (allInsideProject && DELETE_LIKE_ACTIONS.has(request.action)) {
    return dangerousDecision(
      request,
      `Inside-project ${request.action} requires explicit approval unless an allow rule matches.`,
      [
        {
          category: "defaultProjectPolicy",
          source: { kind: "default", label: "built-in project default" },
          actions: [request.action],
          reason: "Deletes, moves, and renames inside the project require stricter review.",
        },
      ],
      warnedFingerprints,
    );
  }

  if ((request.action === "read" || request.action === "list") && !normalizedPaths.some((path) => isGatedOutsidePath(policy, path, request.action))) {
    return allowDecision(request, `System-wide ${request.action} is allowed by default policy after protections pass.`, [
      {
        category: "defaultProjectPolicy",
        source: { kind: "default", label: "built-in system read default" },
        actions: [request.action],
        reason: "Reads and listings outside the project are allowed unless a credential or protected-path rule matches.",
      },
    ]);
  }

  const blockedPath = outsidePathLabel(normalizedPaths.filter((path) => !path.isInsideProject));
  if (request.action === "read" || request.action === "list") {
    return denyDecision(request, "medium", `Outside-project ${request.action} requires an explicit allowPaths or readOnlyPaths rule.${blockedPath}`, [], false);
  }

  if (PATH_MUTATION_ACTIONS.has(request.action)) {
    return denyDecision(request, "dangerous", `Outside-project ${request.action} requires an explicit allowPaths rule and no matching protection.${blockedPath}`, [], false);
  }

  return denyDecision(request, "medium", "No GuardMe path allow rule matched this request.", [], false);
}

interface DiscoveryPathProtection {
  readonly matchedRule: MatchedRule;
  readonly reason: string;
  readonly path: NormalizedPolicyPath;
}

/**
 * Protections matched by discovery-synthesized targets (protected descendants
 * of a broad grep/find/rg root) are approval-gated instead of hard-denied:
 * the search only traverses the protected file, it does not target it.
 * zeroAccessPaths matches stay hard, and a reviewed exact whole-command allow
 * counts as user sign-off on the traversal.
 */
function discoveryTraversalDecision(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  discoveryPaths: readonly NormalizedPolicyPath[],
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision | undefined {
  if (discoveryPaths.length === 0) {
    return undefined;
  }

  const zero = firstMatchingPathRule(policy.zeroAccessPaths, discoveryPaths, request.action, true);
  if (zero) {
    return denyDecision(request, "hard-denied", zero.reason ?? "Path is blocked by zeroAccessPaths.", [matchedRule(zero)], true);
  }

  if (request.command && firstMatchingExactWholeCommandAllowRule(policy.allowCommands, request.command)) {
    return undefined;
  }

  const unallowedPaths = discoveryPaths.filter((path) => !firstPathAllow(policy, path, request.action));
  const protection = firstDiscoveryPathProtection(policy, unallowedPaths, request.action);
  if (!protection) {
    return undefined;
  }

  const targetLabel = redactSensitiveText(protection.path.projectRelativePath ?? protection.path.rawPath);
  return dangerousDecision(
    request,
    `Broad ${request.action} discovery would traverse protected path '${targetLabel}'. Narrow the search to specific files or directories, or ask the user for approval. ${protection.reason}`,
    [protection.matchedRule],
    warnedFingerprints,
    "path-protected",
  );
}

/**
 * A recursive content search covered by the protected-root checks needs
 * approval if it would pass a protected location. A reviewed exact
 * whole-command allow counts as sign-off.
 */
function recursiveSearchDecision(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  directPaths: readonly NormalizedPolicyPath[],
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision | undefined {
  if (request.command && firstMatchingExactWholeCommandAllowRule(policy.allowCommands, request.command)) {
    return undefined;
  }
  for (const path of directPaths) {
    if (!path.recursiveSearch || !requiresProtectedSearchChecks(path)) {
      continue;
    }
    const found = protectedRuleUnderRoot(policy, path.canonicalPath, path.searchIncludesHidden ?? true);
    if (found) {
      const rootLabel = redactSensitiveText(path.rawPath);
      return dangerousDecision(
        request,
        `Recursive search of '${rootLabel}' would read protected '${found.rule.pattern}'. Search a narrower directory or specific files, or ask the user for approval.`,
        [matchedRule(found.rule)],
        warnedFingerprints,
        "path-protected",
      );
    }
  }
  return undefined;
}

function firstDiscoveryPathProtection(
  policy: MergedGuardMePolicyConfig,
  paths: readonly NormalizedPolicyPath[],
  action: PolicyAction,
): DiscoveryPathProtection | undefined {
  for (const path of paths) {
    const credential = firstCredentialLikePathDenial(policy, [path], action);
    if (credential) {
      return { matchedRule: credential.matchedRule, reason: credential.reason, path };
    }
    const hard = firstHardPathDenial(policy, [path], action);
    if (hard) {
      return { matchedRule: matchedRule(hard.rule), reason: hard.reason, path };
    }
    const deny = firstMatchingPathRule(policy.denyPaths, [path], action);
    if (deny) {
      return { matchedRule: matchedRule(deny), reason: deny.reason ?? `Path denied by ${deny.source.kind} policy.`, path };
    }
  }
  return undefined;
}

function firstOutsidePathDefaultDenial(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  normalizedPaths: readonly NormalizedPolicyPath[],
): PolicyDecision | undefined {
  if (normalizedPaths.length === 0) {
    return undefined;
  }

  const outsideWithoutAllow = normalizedPaths.filter((path) => isGatedOutsidePath(policy, path, request.action));
  if (outsideWithoutAllow.length === 0) {
    return undefined;
  }

  const blockedPath = outsidePathLabel(outsideWithoutAllow);
  if (request.action === "read" || request.action === "list") {
    return denyDecision(request, "medium", `Outside-project ${request.action} requires an explicit allowPaths or readOnlyPaths rule.${blockedPath}`, [], false);
  }

  if (PATH_MUTATION_ACTIONS.has(request.action)) {
    return denyDecision(request, "dangerous", `Outside-project ${request.action} requires an explicit allowPaths rule and no matching protection.${blockedPath}`, [], false);
  }

  return denyDecision(request, "medium", `Outside-project shell path access requires an explicit path allow rule.${blockedPath}`, [], false);
}

/**
 * Outside the project, reads, listings and existence tests are open across the
 * system once the credential and protected-path rules (checked earlier) pass;
 * writes, edits, deletes, moves and renames need an allowPaths rule (the temp
 * directories by default). `cd` keeps the boundary because GuardMe resolves
 * later relative paths against the project, not the new directory.
 */
function isGatedOutsidePath(policy: MergedGuardMePolicyConfig, path: NormalizedPolicyPath, requestAction: PolicyAction): boolean {
  if (path.isInsideProject || path.existenceCheck) {
    return false;
  }
  const action = path.action ?? requestAction;
  if ((action === "read" || action === "list") && !path.directoryChange && !hasUnresolvedShellReference(path.rawPath)) {
    return false;
  }
  return !firstPathAllow(policy, path, action);
}

// `$VAR/x`, backticks and `~user/x` cannot be checked against credential
// rules, so reading them keeps the project boundary.
function hasUnresolvedShellReference(rawPath: string): boolean {
  return rawPath.includes("$") || rawPath.includes("`") || /^~[^/]/u.test(rawPath);
}

// The command classification is the source of truth for how each path is
// accessed, so `cd` and existence-test flags hold even when a caller builds
// targets without them.
function withCommandAccessFlags(path: NormalizedPolicyPath, command: CommandClassification | undefined): NormalizedPolicyPath {
  const accesses = command?.pathAccesses.filter((access) => access.rawPath === path.rawPath) ?? [];
  if (accesses.length === 0) {
    return path;
  }
  const directoryChange = path.directoryChange || accesses.some((access) => access.directoryChange);
  const existenceCheck = (path.existenceCheck ?? true) && accesses.every((access) => access.existenceOnly);
  return { ...path, directoryChange, existenceCheck };
}

/**
 * Names the first offending path so a blocked compound command shows which
 * operand failed instead of leaving the user to guess from the full command.
 */
function outsidePathLabel(paths: readonly NormalizedPolicyPath[]): string {
  const first = paths[0];
  if (!first) {
    return "";
  }
  const label = redactSensitiveText(first.rawPath);
  const action = first.action ? ` (${first.action})` : "";
  const more = paths.length > 1 ? ` (+${paths.length - 1} more)` : "";
  // A loop variable or a name assigned in a branch stays unresolved; agents
  // rephrased such commands several times before writing the path out.
  const unresolved = paths.some((path) => path.rawPath.includes("$"))
    ? " GuardMe cannot resolve a variable set in a loop, a branch or more than once: write the path literally, or assign it once on its own top-level line."
    : "";
  return ` Blocked path: '${label}'${action}${more}.${unresolved}`;
}

function firstCredentialLikePathDenial(
  policy: MergedGuardMePolicyConfig,
  paths: readonly NormalizedPolicyPath[],
  action: PolicyAction,
): { readonly matchedRule: MatchedRule; readonly reason: string } | undefined {
  for (const path of paths) {
    const pattern = credentialLikePathPattern(path);
    if (!pattern) {
      continue;
    }

    const policyRule = firstMatchingPathRule(policy.zeroAccessPaths, [path], action, true)
      ?? firstMatchingPathRule(policy.denyPaths, [path], action)
      ?? firstMatchingPathRule(policy.protectedCredentialPaths, [path], action, true);
    if (policyRule) {
      const rule = matchedRule(policyRule);
      return {
        reason: formatProtectedRuleReason(rule, policyRule.reason ?? "Credential-like path is protected by GuardMe."),
        matchedRule: rule,
      };
    }

    const matchedRuleFallback: MatchedRule = {
      category: "hardDeny",
      source: { kind: "builtin", label: "credential path classifier" },
      pattern,
      actions: [action],
      reason: "Credential-like files and directories are unavailable to LLM tool calls.",
    };
    return {
      reason: formatProtectedRuleReason(matchedRuleFallback, "Credential-like files and directories are unavailable to LLM tool calls."),
      matchedRule: matchedRuleFallback,
    };
  }
  return undefined;
}

function formatProtectedRuleReason(rule: MatchedRule, reason: string): string {
  const patternLabel = rule.pattern ? ` ${rule.pattern}` : "";
  // Says why no approval is offered: a user reading the refusal must see it differs from a routine prompt.
  return `Protected by GuardMe: ${rule.category}${patternLabel} -> ${reason} What it holds would be sent to the model, so this is blocked and no approval allows it.\nNote: Try using the tool when one is available that matches the command intent.`;
}

/** Check the identity invariants even in a pass that skips normal command policy. */
export function inspectPolicyPathIdentities(request: PolicyRequest, command: CommandClassification): PolicyDecision | undefined {
  const paths = normalizedRequestPaths(request, command);
  return processEnvironmentDenial(request, paths, command, true) ?? pathIdentityDenial(request, paths, command, true);
}

function normalizedRequestPaths(request: PolicyRequest, command: CommandClassification | undefined): readonly NormalizedPolicyPath[] {
  return request.targets
    .filter((target): target is PathTarget => target.kind === "path")
    .map((target) => withCommandAccessFlags(normalizedPathFromTarget(target, request.cwd), command));
}

function processEnvironmentDenial(
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
  coarsePathActions: boolean,
): PolicyDecision | undefined {
  if (readsProcessEnvironment(paths, request.action, command, coarsePathActions || command !== undefined)) {
    return hardIdentityDenial(request, "GuardMe blocks reads of process and thread environment files.");
  }
  return undefined;
}

function pathIdentityDenial(
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
  coarsePathActions: boolean,
): PolicyDecision | undefined {
  const accesses = command?.pathAccesses ?? [];
  const coarse = coarsePathActions || command !== undefined;
  // Pi executes the original shell input after approval. No directory
  // snapshot could bind its later expansion to the verified objects.
  const patternedPaths = paths.filter((path) => path.identityVerified !== undefined && hasPathPattern(path.rawPath));
  if (coarse && hasPossibleContentRead(patternedPaths, request.action, command, true, hasPathPattern)) {
    return hardIdentityDenial(request, "GuardMe could not verify the objects matched by a shell path pattern.");
  }
  if (hasUnverifiedPathIdentity(paths, accesses, command)) {
    const unresolved = paths.filter((path) => hasUnresolvedShellReference(path.rawPath));
    const reason = unresolved.length > 0
      ? `Outside-project ${request.action} cannot use an unresolved shell path.${outsidePathLabel(unresolved)}`
      : "GuardMe could not verify an unambiguous identity for one or more paths.";
    return hardIdentityDenial(request, reason);
  }
  if (mayReplaceOutsideLink(paths, accesses, request.action, coarse)) {
    return hardIdentityDenial(request, "GuardMe blocks operations that may remove or replace a symbolic link outside the project.");
  }
  return undefined;
}

function mayReplaceOutsideLink(
  paths: readonly NormalizedPolicyPath[],
  accesses: readonly CommandPathAccess[],
  requestAction: PolicyAction,
  coarsePathActions: boolean,
): boolean {
  const canReplace = (action: PolicyAction) => DELETE_LIKE_ACTIONS.has(action) || (coarsePathActions && PATH_MUTATION_ACTIONS.has(action));
  return paths.some((path) => path.finalSymlinkPath !== undefined && !isPathInside(path.projectRoot, path.finalSymlinkPath)
    && (canReplace(path.action ?? requestAction) || accesses.some((access) => access.rawPath === path.rawPath && canReplace(access.action))));
}

function hardIdentityDenial(request: PolicyRequest, reason: string): PolicyDecision {
  return denyDecision(request, "hard-denied", reason, [
    { category: "hardDeny", source: { kind: "builtin", label: "path identity protection" }, reason },
  ], true);
}

function readsProcessEnvironment(
  paths: readonly NormalizedPolicyPath[],
  requestAction: PolicyAction,
  command: CommandClassification | undefined,
  coarsePathActions: boolean,
): boolean {
  if (paths.some((path) => path.recursiveSearch && (path.action ?? requestAction) === "read"
    && matchesPathSpelling(path, isProcessEnvironmentSearchRoot))) return true;
  const protectedPaths = paths.filter((path) => matchesPathSpelling(path, isProcessEnvironmentPath));
  return hasPossibleContentRead(protectedPaths, requestAction, command, coarsePathActions, isProcessEnvironmentPath);
}

function matchesPathSpelling(path: NormalizedPolicyPath, predicate: (spelling: string) => boolean): boolean {
  return [path.rawPath, path.inputPath, path.absolutePath, path.physicalPath, path.canonicalPath, path.finalSymlinkPath]
    .some((candidate) => candidate !== undefined && predicate(candidate));
}

function hasPossibleContentRead(
  paths: readonly NormalizedPolicyPath[],
  requestAction: PolicyAction,
  command: CommandClassification | undefined,
  coarsePathActions: boolean,
  matchesOperand: (raw: string) => boolean,
): boolean {
  const selectedOperands = new Set(paths.map((path) => path.rawPath));
  const accesses = command?.pathAccesses.filter((access) => selectedOperands.has(access.rawPath) || matchesOperand(access.rawPath)) ?? [];
  // A coarse tag is not proof: a transfer may tag both operands as writes,
  // and a command that normally lists may read a file in some modes.
  if (accesses.some((access) => access.action !== "list")) return true;
  const listings = new Set(accesses.filter((access) => !access.existenceOnly && !access.directoryChange).map((access) => access.rawPath));
  if (command && listings.size > 0) {
    const segments = extractExecutableCommandSegments(command.rawCommand);
    if ([...listings].some((operand) => !isProvenShellListing(segments, operand))) return true;
  }

  const checkedOperands = new Set(accesses.map((access) => access.rawPath));
  return paths.some((path) => {
    const hasNonContentAccess = checkedOperands.has(path.rawPath);
    if (path.action === undefined && path.existenceCheck && hasNonContentAccess) return false;
    const action = path.action ?? requestAction;
    if (action === "list") return coarsePathActions && !hasNonContentAccess;
    return action === "read" || action === "edit" || action === "shell" || coarsePathActions;
  });
}

function isProvenShellListing(segments: readonly ExecutableCommandSegment[], operand: string): boolean {
  const matching = segments.filter((segment) => segment.classification.pathAccesses.some((access) => access.rawPath === operand));
  return matching.length > 0 && matching.every((segment) => isNonContentListing(segment, operand));
}

function isNonContentListing(segment: ExecutableCommandSegment, operand: string): boolean {
  const accesses = segment.classification.pathAccesses.filter((access) => access.rawPath === operand);
  if (accesses.some((access) => access.action !== "list")) return false;
  if (accesses.every((access) => access.existenceOnly || access.directoryChange) || segment.commandName === "ls") return true;
  if (segment.commandName !== "tree" && segment.commandName !== "find") return false;
  // Only ordinary operand-only listings are proven here. Do not infer the
  // effects of options, such as a file-input mode, from a list label.
  const words = tokenizeShellCommand(segment.normalizedText);
  const executable = words.findIndex((word) => !isEnvAssignment(word));
  return basename(words[executable] ?? "") === segment.commandName
    && words.slice(executable + 1).every((word) => !word.startsWith("-") && segment.targetPaths.includes(word));
}

export function hasPathPattern(raw: string): boolean {
  return COMMAND_GLOB_CHARACTERS.test(raw);
}

function hasUnverifiedPathIdentity(
  paths: readonly NormalizedPolicyPath[],
  accesses: readonly CommandPathAccess[],
  command: CommandClassification | undefined,
): boolean {
  const metadataOperands = unresolvedMetadataOperands(paths, accesses, command);
  const mapped = new Map<string, NormalizedPolicyPath>();
  for (const path of paths) {
    if (path.identityVerified === false && !metadataOperands.has(path.rawPath)) return true;
    if (!path.identityVerified) continue; // Discovery hints and metadata are not identity evidence.
    const previous = mapped.get(path.rawPath);
    if (previous && !samePathIdentity(previous, path)) return true;
    mapped.set(path.rawPath, path);
  }
  return accesses.some((access) => !metadataOperands.has(access.rawPath)
    && (!mapped.has(access.rawPath) || access.rawPath.startsWith("~") || hasUnresolvedShellReference(access.rawPath)));
}

// An unresolved operand may reach the ordinary metadata-test policy, but it
// never stands in for a filesystem identity or for another use of the operand.
function unresolvedMetadataOperands(
  paths: readonly NormalizedPolicyPath[],
  accesses: readonly CommandPathAccess[],
  command: CommandClassification | undefined,
): ReadonlySet<string> {
  const candidates = new Set(paths.filter((path) => path.action === "list" && path.existenceCheck
    && isPlainVariableOperand(path.rawPath)).map((path) => path.rawPath));
  if (!command || candidates.size === 0) return new Set();

  const segments = extractExecutableCommandSegments(command.rawCommand);
  return new Set([...candidates].filter((raw) => isMetadataOnlyOperand(raw, paths, accesses, segments)));
}

function isMetadataOnlyOperand(
  raw: string,
  paths: readonly NormalizedPolicyPath[],
  accesses: readonly CommandPathAccess[],
  segments: readonly ExecutableCommandSegment[],
): boolean {
  const matching = segments.filter((segment) => segment.targetPaths.includes(raw));
  return matching.length > 0 && matching.every(isUnresolvedMetadataTest)
    && paths.every((path) => path.rawPath !== raw || (path.action === "list" && path.existenceCheck))
    && accesses.every((access) => access.rawPath !== raw || access.existenceOnly);
}

function samePathIdentity(left: NormalizedPolicyPath, right: NormalizedPolicyPath): boolean {
  return left.canonicalPath === right.canonicalPath && left.absolutePath === right.absolutePath && left.finalSymlinkPath === right.finalSymlinkPath
    && left.projectRoot === right.projectRoot && left.isInsideProject === right.isInsideProject
    && left.exists === right.exists;
}

function firstHardPathDenial(
  policy: MergedGuardMePolicyConfig,
  paths: readonly NormalizedPolicyPath[],
  action: PolicyAction,
): { readonly rule: SourcedGuardMePathRule; readonly reason: string } | undefined {
  for (const path of paths) {
    const pathAction = path.action ?? action;
    const zero = firstMatchingPathRule(policy.zeroAccessPaths, [path], action, true);
    if (zero) {
      return { rule: zero, reason: zero.reason ?? "Path is blocked by zeroAccessPaths." };
    }

    const credential = firstMatchingPathRule(policy.protectedCredentialPaths, [path], action, true);
    if (credential) {
      return { rule: credential, reason: credential.reason ?? "Credential-like path is protected." };
    }

    if (PATH_MUTATION_ACTIONS.has(pathAction)) {
      const readOnly = firstMatchingPathRule(policy.readOnlyPaths, [path], action, true);
      if (readOnly) {
        return { rule: readOnly, reason: readOnly.reason ?? "Path is read-only and cannot be mutated." };
      }
    }

    if (DELETE_LIKE_ACTIONS.has(pathAction)) {
      const noDelete = firstMatchingPathRule(policy.noDeletePaths, [path], action, true);
      if (noDelete) {
        return { rule: noDelete, reason: noDelete.reason ?? "Path cannot be deleted, moved, or renamed." };
      }
    }
  }
  return undefined;
}

function firstPathAllow(
  policy: MergedGuardMePolicyConfig,
  path: NormalizedPolicyPath,
  action: PolicyAction,
): SourcedGuardMePathRule | undefined {
  if (!path.identityVerified) return undefined;
  const allow = firstMatchingPathRule(policy.allowPaths, [path], action, false, "resolved");
  if (allow) {
    return allow;
  }
  const pathAction = path.action ?? action;
  if (pathAction === "read" || pathAction === "list") {
    // readOnlyPaths are protections first, read grants second: outside the
    // project only rules anchored to an absolute or home-relative location
    // grant reads, so `**/.git/**`-style globs cannot open the whole disk.
    const readOnlyRules = path.isInsideProject
      ? policy.readOnlyPaths
      : policy.readOnlyPaths.filter((rule) => isAnchoredPolicyPathPattern(rule.pattern));
    return firstMatchingPathRule(readOnlyRules, [path], action, true, "resolved");
  }
  return undefined;
}

function firstMatchingPathRule(
  rules: readonly SourcedGuardMePathRule[],
  paths: readonly NormalizedPolicyPath[],
  action: PolicyAction,
  ignoreRuleActions = false,
  candidateScope: "all" | "resolved" = "all",
): SourcedGuardMePathRule | undefined {
  return rules.find((rule) => paths.some((path) => {
    const pathAction = path.action ?? action;
    if (!ignoreRuleActions && rule.actions && rule.actions.length > 0 && (!isPathRuleAction(pathAction) || !rule.actions.includes(pathAction))) {
      return false;
    }
    return matchPolicyPathPattern(rule.pattern, path, { candidateScope }).matched;
  }));
}

function isPathRuleAction(action: PolicyAction): action is PathPolicyAction {
  return PATH_RULE_ACTIONS.has(action);
}

function firstMatchingCommandRule(rules: readonly SourcedGuardMeRule[], command: string): SourcedGuardMeRule | undefined {
  const candidates = commandRuleMatchCandidates(command);
  return firstMatchingCommandRuleForCandidates(rules, candidates);
}

function firstMatchingSegmentCommandRule(
  rules: readonly SourcedGuardMeRule[],
  segment: ExecutableCommandSegment,
): SourcedGuardMeRule | undefined {
  return firstMatchingCommandRuleForCandidates(rules, segment.matchCandidates);
}

function firstMatchingExactSegmentCommandRule(
  rules: readonly SourcedGuardMeRule[],
  segment: ExecutableCommandSegment,
): SourcedGuardMeRule | undefined {
  return firstMatchingExactCommandRuleForCandidates(rules, segment.matchCandidates);
}

function firstMatchingExactWholeCommandAllowRule(
  rules: readonly SourcedGuardMeRule[],
  command: string,
): SourcedGuardMeRule | undefined {
  const segmentCandidates = commandHasMultipleShellSegments(command)
    ? []
    : commandSegmentRuleMatchCandidates(command).filter((candidate) => !commandHasMultipleShellSegments(candidate));
  return firstMatchingExactCommandRuleForCandidates(rules, uniqueStrings([normalizeCommandText(command), ...segmentCandidates]));
}

function firstMatchingCommandRuleForCandidates(
  rules: readonly SourcedGuardMeRule[],
  candidates: readonly string[],
): SourcedGuardMeRule | undefined {
  return rules.find((rule) => commandRuleMatchesCandidates(rule, candidates));
}

function firstMatchingExactCommandRuleForCandidates(
  rules: readonly SourcedGuardMeRule[],
  candidates: readonly string[],
): SourcedGuardMeRule | undefined {
  return rules.find((rule) => !hasCommandGlob(rule.pattern) && commandRuleMatchesCandidates(rule, candidates));
}

function commandRuleMatchesCandidates(rule: SourcedGuardMeRule, candidates: readonly string[]): boolean {
  const regex = commandGlobToRegExp(rule.pattern);
  return candidates.some((candidate) => regex.test(normalizeCommandText(candidate)));
}

function commandSegmentRequiresExactAllow(
  segment: ExecutableCommandSegment,
  requestRequiresExact: boolean,
  projectScopedDelete: boolean,
): boolean {
  if (requestRequiresExact) {
    return true;
  }
  if (projectScopedDelete) {
    return false;
  }
  return segment.risk === "dangerous" || segment.action === "delete" || segment.action === "move" || segment.action === "rename";
}

function commandSegmentPolicyRequest(parent: PolicyRequest, segment: ExecutableCommandSegment): PolicyRequest {
  const parentCommand = normalizeCommandText(parent.command ?? "");
  const segmentSeed = parentCommand !== segment.normalizedText || segment.sourceKind !== "top-level"
    ? `command-segment:${segment.sourceKind}:${segment.normalizedText}`
    : undefined;
  const fingerprintSeed = [parent.fingerprintSeed, segmentSeed].filter((value): value is string => Boolean(value)).join(":");
  return {
    ...parent,
    action: segment.action,
    command: segment.normalizedText,
    targets: segment.targetPaths.map((targetPath) => ({ kind: "path" as const, raw: targetPath })),
    riskHint: segment.risk,
    ...(fingerprintSeed ? { fingerprintSeed } : {}),
    policyMissingGuidance: parent.policyMissingGuidance ?? `Use guarded built-in tools when possible. ${ASK_BY_RETRY}`,
    policyMissingRecommendation: parent.policyMissingRecommendation ?? `Request user approval or add an exact allowCommands rule for '${redactSensitiveText(segment.normalizedText)}'.`,
  };
}

function commandSegmentDangerousReason(
  segment: ExecutableCommandSegment,
  dangerousRule: SourcedGuardMeRule | undefined,
  aggregateCommand: CommandClassification | undefined,
  failureIndex: number,
): string {
  const segmentLabel = redactSensitiveText(segment.normalizedText);
  const baseReason = dangerousRule?.reason ?? segment.reason ?? aggregateCommand?.reason ?? "Dangerous command segment requires coaching or user approval.";
  const prefix = failureIndex === 0 ? "" : "Another ";
  return `${prefix}Shell segment '${segmentLabel}' requires an exact allowCommands rule or user approval. ${baseReason}`;
}

function commandSegmentPolicyMissingReason(segment: ExecutableCommandSegment, allowedSegments: readonly string[]): string {
  const segmentLabel = redactSensitiveText(segment.normalizedText);
  return `No allowCommands rule matches shell segment '${segmentLabel}'. GuardMe blocks unclassified shell command segments by default.${allowedSegmentsSummary(allowedSegments)}`;
}

function allowedSegmentsSummary(allowedSegments: readonly string[]): string {
  if (allowedSegments.length === 0) {
    return "";
  }
  const suffix = allowedSegments.length === 1 ? "" : "s";
  return ` Previously allowed segment${suffix}: ${allowedSegments.map(redactSensitiveText).join(", ")}.`;
}

function commandDefaultDenyRule(segment: ExecutableCommandSegment): MatchedRule {
  return {
    category: "commandDefaultDeny",
    source: { kind: "default", label: "command default deny" },
    actions: [segment.action],
    pattern: segment.normalizedText,
    reason: "Every executable shell segment requires an explicit allowCommands rule after deny/path/script checks pass.",
  };
}

function commandSegmentExactAllowRequiredRule(segment: ExecutableCommandSegment): MatchedRule {
  return {
    category: "commandDefaultDeny",
    source: { kind: "default", label: "exact command allow required" },
    actions: [segment.action],
    pattern: segment.normalizedText,
    reason: "Dangerous, delete, move, and rename shell segments require an exact allowCommands rule or user approval.",
  };
}

function selectHighestRiskSegmentFailure(failures: readonly CommandSegmentFailure[]): CommandSegmentFailure {
  return [...failures].sort((left, right) => segmentFailurePriority(right) - segmentFailurePriority(left))[0] ?? failures[0]!;
}

function segmentFailurePriority(failure: CommandSegmentFailure): number {
  if (failure.kind === "dangerous" || failure.risk === "dangerous") {
    return 2;
  }
  return failure.kind === "low-risk" ? 0 : 1;
}

function appendAdditionalFailureSummary(
  reason: string,
  selectedFailure: CommandSegmentFailure,
  failures: readonly CommandSegmentFailure[],
): string {
  const additional = failures.filter((failure) => failure !== selectedFailure);
  if (additional.length === 0) {
    return reason;
  }
  const labels = additional.slice(0, MAX_LISTED_ADDITIONAL_FAILURES).map((failure) => redactSensitiveText(failure.segment.normalizedText));
  const suffix = additional.length > labels.length ? ` and ${additional.length - labels.length} more` : "";
  return `${reason} Additional unapproved segment${additional.length === 1 ? "" : "s"}: ${labels.join(", ")}${suffix}.`;
}

function dedupeMatchedRules(rules: readonly MatchedRule[]): readonly MatchedRule[] {
  const seen = new Set<string>();
  return rules.filter((rule) => {
    const key = `${rule.category}\u0000${rule.source.kind}\u0000${rule.pattern ?? ""}\u0000${rule.reason ?? ""}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

function uniqueStrings(values: readonly string[]): readonly string[] {
  return [...new Set(values)];
}

function commandHasMultipleShellSegments(command: string): boolean {
  return /(?:\n|\r|;|&&|\|\||\|&|(?<![<>])\|(?![|&])|(?<![&<>|])&(?![&>|]))/u.test(command);
}

export function hasCommandGlob(pattern: string): boolean {
  return /[*?]/u.test(pattern);
}

function normalizeCommandText(command: string): string {
  return command.trim().replaceAll(/\s+/g, " ");
}

export function commandGlobToRegExp(pattern: string): RegExp {
  const normalizedPattern = normalizeCommandText(pattern);
  const optionalTrailingArguments = normalizedPattern.endsWith(" *");
  const globPattern = optionalTrailingArguments ? normalizedPattern.slice(0, -2) : normalizedPattern;
  let source = "";
  for (const character of globPattern) {
    if (character === "*") {
      source += ".*";
      continue;
    }
    if (character === "?") {
      source += ".";
      continue;
    }
    source += escapeRegExp(character);
  }
  if (optionalTrailingArguments) {
    source += String.raw`(?:\s+.*)?`;
  }
  return new RegExp(`^${source}$`);
}

function escapeRegExp(character: string): string {
  return /[\\^$+?.()|[\]{}]/.test(character) ? `\\${character}` : character;
}

function allowDecision(request: PolicyRequest, reason: string, matchedRules: readonly MatchedRule[]): PolicyDecision {
  return {
    outcome: "allow",
    action: request.action,
    risk: request.riskHint ?? "low",
    reason,
    matchedRules,
    ...(request.reasonCode ? { reasonCode: request.reasonCode } : {}),
  };
}

function denyDecision(
  request: PolicyRequest,
  risk: PolicyDecision["risk"],
  reason: string,
  matchedRules: readonly MatchedRule[],
  hard: boolean,
  reasonCode?: PolicyReasonCode,
): PolicyDecision {
  return {
    outcome: "deny",
    action: request.action,
    risk,
    reason,
    matchedRules,
    block: true,
    hard,
    ...(reasonCode ?? request.reasonCode ? { reasonCode: reasonCode ?? request.reasonCode } : {}),
  };
}

function dangerousDecision(
  request: PolicyRequest,
  reason: string,
  matchedRules: readonly MatchedRule[],
  warnedFingerprints: ReadonlySet<string> | undefined,
  reasonCode: PolicyReasonCode = "dangerous-command",
): PolicyDecision {
  return coachableDecision({
    request,
    risk: "dangerous",
    reason,
    matchedRules,
    warnedFingerprints,
    reasonCode,
    guidance: "Narrow the scope, prefer non-destructive inspection first, or ask the user before retrying.",
    recommendation: "Use a safer, narrower command before retrying.",
  });
}

function policyMissingCommandDecision(
  request: PolicyRequest,
  command: CommandClassification | undefined,
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision {
  const commandLabel = request.command ? `'${redactSensitiveText(normalizeCommandText(request.command))}'` : "the requested shell command";
  return coachableDecision({
    request,
    risk: request.riskHint === "dangerous" || command?.risk === "dangerous" ? "dangerous" : "medium",
    reason: request.policyMissingReason ?? `No allowCommands rule matches ${commandLabel}. GuardMe blocks unclassified shell commands by default.`,
    matchedRules: [
      {
        category: "commandDefaultDeny",
        source: { kind: "default", label: "command default deny" },
        actions: [request.action],
        ...(request.command ? { pattern: normalizeCommandText(request.command) } : {}),
        reason: "Every executable shell segment requires an explicit allowCommands rule unless a stronger deny/dangerous/hard rule already matched.",
      },
    ],
    warnedFingerprints,
    reasonCode: request.reasonCode ?? "policy-missing-command",
    guidance: request.policyMissingGuidance ?? `Use a guarded built-in file tool when possible. ${ASK_BY_RETRY}`,
    recommendation: request.policyMissingRecommendation ?? "Request user approval or add a narrow command policy rule before retrying.",
  });
}

function coachableDecision(options: {
  readonly request: PolicyRequest;
  readonly risk: RiskLevel;
  readonly reason: string;
  readonly matchedRules: readonly MatchedRule[];
  readonly warnedFingerprints: ReadonlySet<string> | undefined;
  readonly reasonCode: PolicyReasonCode;
  readonly guidance: string;
  readonly recommendation: string;
}): PolicyDecision {
  const fingerprint = createPolicyFingerprint(options.request);
  const commandSegment = options.request.command ? normalizeCommandText(options.request.command) : undefined;
  // Dangerous, delete, move and script segments are only ever allowed by an exact rule.
  const generalise = options.reasonCode === "policy-missing-command" && options.risk === "medium" && !options.request.requiresExactCommandAllow;
  // The saved rule leaves out `> a.log 2>&1`: a session approval then holds when only the log file changes.
  const ruleText = commandSegment && !commandHasMultipleShellSegments(commandSegment) ? withoutOutputRedirections(commandSegment) || commandSegment : commandSegment;
  const suggestedCommandRule = ruleText && generalise ? suggestCommandRule(ruleText) : ruleText;
  if (options.warnedFingerprints?.has(fingerprint)) {
    return {
      outcome: "needs-user-decision",
      action: options.request.action,
      risk: options.risk,
      reason: options.reason,
      matchedRules: options.matchedRules,
      fingerprint,
      prompt: true,
      choices: USER_DECISIONS,
      recommendation: options.recommendation,
      reasonCode: options.reasonCode,
      ...(suggestedCommandRule ? { suggestedCommandRule, commandSegment } : {}),
    };
  }

  return {
    outcome: "coach",
    action: options.request.action,
    risk: options.risk,
    reason: options.reason,
    matchedRules: options.matchedRules,
    block: true,
    fingerprint,
    guidance: options.guidance,
    recommendation: options.recommendation,
    reasonCode: options.reasonCode,
    ...(suggestedCommandRule ? { suggestedCommandRule, commandSegment } : {}),
  };
}

// Tools whose first argument names the command: the rule keeps it ("git push *").
const SUBCOMMAND_TOOLS = new Set([
  "git", "gh", "npm", "pnpm", "yarn", "npx", "docker", "kubectl", "cargo", "go", "pip", "apt", "apt-get", "brew", "systemctl", "terraform", "make",
]);
// Wrappers and interpreters run whatever their arguments say, so "<name> *" would allow anything.
const EXACT_ONLY_COMMANDS = new Set([
  "sudo", "env", "xargs", "sh", "bash", "zsh", "eval", "exec", "nohup", "time", "ssh", "python", "python3", "node", "perl", "ruby",
]);
const PLAIN_COMMAND_WORD = /^[\w.@+/-]+$/u;

/** The rule an approval saves for a shell segment: the kind of command, not its literal text. */
export function suggestCommandRule(segment: string): string {
  const text = normalizeCommandText(segment);
  const [name, subcommand] = tokenizeShellCommand(text);
  if (!name || !PLAIN_COMMAND_WORD.test(name) || EXACT_ONLY_COMMANDS.has(basename(name))) {
    return text;
  }
  if (!SUBCOMMAND_TOOLS.has(name)) {
    return `${name} *`;
  }
  return subcommand && /^[a-z][\w:-]*$/u.test(subcommand) ? `${name} ${subcommand} *` : text;
}

function credentialLikePathPattern(path: NormalizedPolicyPath): string | undefined {
  for (const candidate of credentialPathCandidates(path)) {
    const pattern = credentialCandidatePattern(candidate);
    if (pattern) {
      return pattern;
    }
  }
  return undefined;
}

const CREDENTIAL_BASENAME_PREFIXES = [".npmrc", ".pypirc", ".netrc"] as const;
const CREDENTIAL_SEGMENT_PREFIXES = [".ssh", ".gnupg", ".1password", ".aws", ".azure"] as const;

function credentialCandidatePattern(candidate: string): string | undefined {
  const basename = candidate.split("/").pop() ?? candidate;
  return envCredentialPattern(candidate, basename)
    ?? basenameCredentialPattern(basename)
    ?? segmentCredentialPattern(candidate)
    ?? cloudConfigCredentialPattern(candidate)
    ?? keywordCredentialPattern(basename);
}

function envCredentialPattern(candidate: string, basename: string): string | undefined {
  if (!isProtectedEnvPathCandidate(candidate)) {
    return undefined;
  }
  return basename === ".env" ? ".env" : ".env variant";
}

function basenameCredentialPattern(basename: string): string | undefined {
  return CREDENTIAL_BASENAME_PREFIXES.some((prefix) => basename.startsWith(prefix)) ? basename : undefined;
}

function segmentCredentialPattern(candidate: string): string | undefined {
  return CREDENTIAL_SEGMENT_PREFIXES.find((prefix) => hasPathSegmentPrefix(candidate, prefix));
}

function cloudConfigCredentialPattern(candidate: string): string | undefined {
  if (candidate.includes("/.config/gcloud") || candidate.startsWith(".config/gcloud")) {
    return ".config/gcloud";
  }
  return candidate.endsWith("/.docker/config.json") || candidate === ".docker/config.json" ? ".docker/config.json" : undefined;
}

function keywordCredentialPattern(basename: string): string | undefined {
  return containsCredentialKeyword(basename) ? "credential-like filename" : undefined;
}

function credentialPathCandidates(path: NormalizedPolicyPath): readonly string[] {
  return [path.rawPath, path.inputPath, path.projectRelativePath, path.absolutePath, path.canonicalPath, path.finalSymlinkPath]
    .filter((candidate): candidate is string => typeof candidate === "string" && candidate.trim() !== "")
    .map((candidate) => toPosixPath(candidate).toLowerCase());
}

function hasPathSegmentPrefix(path: string, segmentPrefix: string): boolean {
  return path.split("/").some((segment) => segment.startsWith(segmentPrefix));
}

function isProtectedEnvPathCandidate(path: string): boolean {
  return path.split("/").filter(Boolean).some(isProtectedEnvFileSegment);
}

function matchedRule(rule: SourcedGuardMeRule | SourcedGuardMePathRule): MatchedRule {
  return {
    category: rule.section,
    source: rule.source,
    pattern: rule.pattern,
    actions: rule.actions,
    reason: rule.reason,
  };
}

function hardDenyMatchedRule(command: CommandClassification, category: MatchedRule["category"] = "hardDeny"): MatchedRule {
  return {
    category,
    source: { kind: "builtin", label: "command classifier" },
    pattern: command.matchedPatterns.join(" ") || command.commandName,
    actions: command.actions,
    reason: command.reason,
  };
}

function isCanonicalSpelling(path: string | undefined): path is string {
  return path !== undefined && isAbsolute(path) && resolve(path) === path;
}

function normalizedPathFromTarget(target: MappedPathTarget, cwd: string): NormalizedPolicyPath {
  const projectRoot = target.projectRoot ?? resolve(cwd);
  const inputPath = stripPiPathPrefix(target.raw);
  // Incomplete identities are retained for protection checks, never for grants.
  const absolutePath = target.absolutePath ?? resolve(cwd, inputPath);
  const canonicalPath = target.canonicalPath ?? absolutePath;
  const isInsideProject = target.isInsideProject !== false && isPathInside(projectRoot, canonicalPath);
  const projectRelativePath = isInsideProject ? toPosixPath(relative(projectRoot, canonicalPath) || ".") : undefined;
  const patternOnly = target.discovery && target.action !== "read" && target.absolutePath === undefined
    && target.canonicalPath === undefined && target.projectRoot === undefined && target.exists === undefined;
  const identityVerified = !patternOnly && isCanonicalSpelling(target.canonicalPath) && isCanonicalSpelling(target.projectRoot)
    && (target.absolutePath === undefined || isAbsolute(target.absolutePath))
    && (target.finalSymlinkPath === undefined || (target.exists === true && isCanonicalSpelling(target.finalSymlinkPath)))
    && (target.isInsideProject !== true || isInsideProject)
    && (target.projectRelativePath === undefined || target.projectRelativePath === projectRelativePath);

  return {
    rawPath: target.raw,
    inputPath,
    absolutePath,
    physicalPath: target.physicalPath,
    canonicalPath,
    finalSymlinkPath: target.finalSymlinkPath,
    projectRoot,
    projectRelativePath,
    exists: target.exists ?? false,
    isInsideProject,
    hadTraversal: target.hadTraversal ?? false,
    identityVerified: patternOnly ? undefined : identityVerified,
    ...(target.discovery ? { discovery: true } : {}),
    ...(target.existenceCheck ? { existenceCheck: true } : {}),
    ...(target.directoryChange ? { directoryChange: true } : {}),
    ...(target.recursiveSearch ? { recursiveSearch: true, searchIncludesHidden: target.searchIncludesHidden ?? true } : {}),
    ...(target.action ? { action: target.action } : {}),
  };
}

