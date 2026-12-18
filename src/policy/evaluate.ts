import { createHash } from "node:crypto";
import { basename, dirname, relative, resolve } from "node:path";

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
  UNRESOLVED_REDIRECT_REASON,
  commandSeparatorSpelling,
  commandHasMultipleShellSegments,
  commandRuleMatchCandidates,
  commandSegmentRuleMatchCandidates,
  localScriptExecutionFromSegment,
  extractExecutableCommandSegments,
  type CommandClassification,
  type CommandPathAccess,
  type ExecutableCommandSegment,
  classifyShellCommand,
  isEnvAssignment,
  isNullOutputSink,
  isRunnerVariable,
  nativeExecutableCandidate,
  tokenizeShellCommand,
  withoutOutputRedirections,
} from "./commands.ts";
import { type NormalizedPolicyPath, isAnchoredPolicyPathPattern, isPathInside, isProcessEnvironmentPath, isProcessEnvironmentSearchRoot, matchPolicyPathPattern, stripPiPathPrefix, toPosixPath } from "./paths.ts";
import { isHarmlessShellSegment } from "./harmless-segments.ts";
import { protectedRuleUnderRoot } from "./recursive-search.ts";
import { redactSensitiveText } from "./redact.ts";
import { containsCredentialKeyword, isProtectedEnvFileSegment } from "./sensitive-paths.ts";

export interface EvaluatePolicyRequestOptions {
  readonly policy: MergedGuardMePolicyConfig;
  readonly request: PolicyRequest;
  readonly commandClassification?: CommandClassification;
  readonly warnedFingerprints?: ReadonlySet<string>;
  /** Reapply package-script defaults only after fresh consent for uninspected input. */
  readonly packageDefaultsAfterInputReview?: boolean;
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
  "inspection-review",
  "hard-denied-command",
  "path-protected",
  "outside-project-path",
]);

// How an agent asks the user: the identical retry opens the approval prompt.
// Agents told to "ask the user" handed off instead and never reached it.
export const ASK_BY_RETRY =
  "To ask the user, retry this exact call unchanged: GuardMe then opens its approval prompt where one can be shown. Only when the retry is refused, ask the user for a narrow allowCommands rule.";

export function evaluatePolicyRequest(options: EvaluatePolicyRequestOptions): PolicyDecision {
  const { request } = options;
  const command = options.commandClassification ?? (request.command ? classifyShellCommand(request.command) : undefined);
  // Do not let a transformed spelling or a supplied partial inventory hide exhaustion.
  const submitted = command?.inspectionError !== "limit" && request.originalCommand && request.originalCommand !== request.command
    ? classifyShellCommand(request.originalCommand) : undefined;
  const ordinary = evaluateOrdinaryPolicyRequest(options, submitted?.inspectionError === "limit" ? submitted : command);
  if (ordinary.outcome === "deny") return ordinary;
  if (!command?.review && request.reviewMode !== "once") {
    // After one-call consent the handler re-evaluates without the review flag.
    // Consent and search roots cannot prove the identity of runtime file operands.
    if (command?.uncheckedRuntimeOperands || submitted?.uncheckedRuntimeOperands) {
      return denyDecision(request, "hard-denied", "GuardMe cannot authorize runtime file operands; pass checked paths literally before retrying.", [], true, "path-protected");
    }
    return ordinary;
  }
  if (command?.review?.checksVisibleCode && ordinary.outcome !== "allow" && ordinary.matchedRules.some(({ category }) => category === "dangerousCommands")) {
    // One-call consent for unknown bytes must not replace a danger decision on visible program text.
    return denyDecision(request, ordinary.risk, `${ordinary.reason} Provide literal, inspectable program input for this command.`, ordinary.matchedRules, true);
  }
  return inspectionReviewDecision(request, command?.review?.reason, options.warnedFingerprints);
}

function evaluateOrdinaryPolicyRequest(options: EvaluatePolicyRequestOptions, command: CommandClassification | undefined): PolicyDecision {
  const { policy, request } = options;
  if (command?.hardDenied || command?.inspectionError) {
    // A visible deny can explain unresolved child inputs, but cannot soften the block or hide exhaustion.
    const visibleDeny = command.inspectionError === "source" && command.unresolvedChildren?.length
      ? firstMatchingCommandRuleForCandidates(policy.denyCommands, requestCommandDenyCandidates(request)) : undefined;
    const rule = visibleDeny ? matchedRule(visibleDeny) : hardDenyMatchedRule(command);
    return denyDecision(request, "hard-denied", visibleDeny?.reason ?? command.reason, [rule], true, request.reasonCode ?? "hard-denied-command");
  }

  if (command?.pathAccesses.some(({ unresolvedRedirect }) => unresolvedRedirect)) {
    return denyDecision(request, "hard-denied", UNRESOLVED_REDIRECT_REASON, [], true, "path-protected");
  }

  const commandCandidates = requestCommandDenyCandidates(request);
  const pathTargets = request.targets.filter((target): target is PathTarget => target.kind === "path");
  const normalizedPaths = pathTargets.map((target) => withCommandAccessFlags(normalizedPathFromTarget(target, request.cwd), command));
  const identityDenial = processEnvironmentReadDenial(request, normalizedPaths, command, commandCandidates)
    ?? directoryChangeDenial(request, normalizedPaths, command);
  if (identityDenial) {
    return identityDenial;
  }

  const commandDeny = firstMatchingCommandRuleForCandidates(policy.denyCommands, commandCandidates);
  if (commandDeny) {
    return denyDecision(request, "medium", commandDeny.reason ?? `Command denied by ${commandDeny.source.kind} policy.`, [matchedRule(commandDeny)], false);
  }

  return evaluatePathsAndSegments(options, command, normalizedPaths);
}

function requestCommandDenyCandidates(request: PolicyRequest): readonly string[] {
  return uniqueStrings([
    ...(request.command ? commandRuleMatchCandidates(request.command) : []),
    ...(request.originalCommand && request.originalCommand !== request.command ? commandRuleMatchCandidates(request.originalCommand) : []),
  ]);
}

function evaluatePathsAndSegments(options: EvaluatePolicyRequestOptions, command: CommandClassification | undefined, normalizedPaths: readonly NormalizedPolicyPath[]): PolicyDecision {
  const { policy, request } = options;
  const directPaths = normalizedPaths.filter((path) => !path.discovery);
  const discoveryPaths = normalizedPaths.filter((path) => path.discovery);
  const credentialPathDenial = firstCredentialLikePathDenial(policy, directPaths, request.action);
  if (credentialPathDenial) {
    return denyDecision(request, "hard-denied", credentialPathDenial.reason, [credentialPathDenial.matchedRule], true);
  }

  const hardPathDenial = firstHardPathDenial(policy, directPaths, request.action);
  if (hardPathDenial) {
    return denyDecision(request, "hard-denied", hardPathDenial.reason, [matchedRule(hardPathDenial.rule)], true);
  }

  const pathDeny = firstMatchingPathRule(policy.denyPaths, directPaths, request.action);
  if (pathDeny) {
    return denyDecision(request, "medium", pathDeny.reason ?? `Path denied by ${pathDeny.source.kind} policy.`, [matchedRule(pathDeny)], false);
  }

  const outsidePathDenial = firstOutsidePathDefaultDenial(policy, request, normalizedPaths);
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
    return evaluateCommandSegments(options, command);
  }

  if (normalizedPaths.length > 0) {
    return evaluatePathDefaultsAndAllows(policy, request, normalizedPaths, options.warnedFingerprints);
  }

  return allowDecision(request, "No GuardMe deny rule matched this request.", []);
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
    originalCommand: request.originalCommand,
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

function evaluateCommandSegments(options: EvaluatePolicyRequestOptions, command: CommandClassification | undefined): PolicyDecision {
  const { policy, warnedFingerprints, packageDefaultsAfterInputReview } = options;
  const request = packageDefaultsAfterInputReview ? { ...options.request, requiresExactCommandAllow: false } : options.request;
  const commandText = request.command ?? "";
  const wholeCommandAllow = firstMatchingExactWholeCommandAllowRule(policy.allowCommands, commandText);
  if (wholeCommandAllow) {
    return allowDecision(request, wholeCommandAllow.reason ?? `Command allowed exactly by ${wholeCommandAllow.source.kind} policy.`, [matchedRule(wholeCommandAllow)]);
  }

  const segments = extractExecutableCommandSegments(commandText);
  if (segments.length === 0) {
    return allowDecision(request, "No executable shell segment was found.", []);
  }

  const result = collectCommandSegmentEvaluations(options, request, command, segments);
  const failures = packageDefaultsAfterInputReview ? result.failures.filter(({ kind }) => kind !== "policy-missing") : result.failures;
  if (failures.length === 0) {
    return allowDecision(request, commandSegmentsAllowedReason(segments, commandText), dedupeMatchedRules(result.matchedAllows));
  }

  return commandSegmentFailureDecision(request, failures, warnedFingerprints);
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
  options: EvaluatePolicyRequestOptions,
  request: PolicyRequest,
  command: CommandClassification | undefined,
  segments: readonly ExecutableCommandSegment[],
): CommandSegmentEvaluationResult {
  const failures: CommandSegmentFailure[] = [];
  const matchedAllows: MatchedRule[] = [];
  const allowedSegments: string[] = [];
  for (const segment of segments) {
    const evaluation = evaluateCommandSegment(options, request, command, segment, allowedSegments, failures.length);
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
  options: EvaluatePolicyRequestOptions,
  request: PolicyRequest,
  command: CommandClassification | undefined,
  segment: ExecutableCommandSegment,
  allowedSegments: readonly string[],
  failureIndex: number,
): CommandSegmentEvaluation {
  const { policy, packageDefaultsAfterInputReview } = options;
  const exactAllow = firstMatchingExactSegmentCommandRule(policy.allowCommands, segment);
  const { wildcardOnlyCandidate } = segment;
  const wildcardOrExactAllow = firstMatchingCommandRuleForCandidates(policy.allowCommands, segment.allowCandidates)
    ?? (wildcardOnlyCandidate ? firstMatchingCommandRuleForCandidates(policy.allowCommands, [wildcardOnlyCandidate], hasCommandGlob) : undefined);
  const trackedRemoval = trackedRemovalTarget(segment, request.trackedPaths);
  const runnerVariable = runnerVariableAssignment(segment);
  // Checked output can waive mutation-only risk, not indirect file access from a config or derived filename.
  const indirectFileReview = packageDefaultsAfterInputReview ? segment.classification.indirectFileReview : undefined;
  const builtinReason = indirectFileReview ?? builtinApprovalReason(trackedRemoval, runnerVariable) ?? rewrittenScriptReason(segment, command, request);
  if (!exactAllow && builtinReason) {
    return { failure: builtinApprovalFailure(request, segment, builtinReason, failureIndex) };
  }
  const projectScopedDelete = isUnattendedPathMutation(segment, request, policy);
  const dangerousRule = firstMatchingCommandRuleForCandidates(policy.dangerousCommands, segment.matchCandidates);
  const segmentRequiresExact = commandSegmentRequiresExactAllow(segment, Boolean(request.requiresExactCommandAllow), projectScopedDelete);

  if (!exactAllow && !dangerousRule && (isHarmlessReadOnlySegment(segment, command, request) || isInspectedShellCarrier(segment, request))) {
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

// An inspected shell string is still subject to the carrier's deny and
// danger rules. Only its separately checked body supplies ordinary eligibility.
function isInspectedShellCarrier(segment: ExecutableCommandSegment, request: PolicyRequest): boolean {
  const source = segment.programSource;
  return !request.requiresExactCommandAllow && segment.programInspected && !segment.dangerous &&
    (source.kind === "shell" || (source.kind === "stdin" && source.shell) || source.kind === "unrecognized");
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
  // Only the redirect risk heuristic is superseded by checked output paths.
  const checked = segment.redirectOnlyDanger ? { ...segment, dangerous: false, requiresUserDecision: false } : segment;
  return isHarmlessShellSegment(checked, resolveAllowedPath, true);
}

function isAllowedRootWrite(request: PolicyRequest, rawPath: string): boolean {
  if (rawPath === "" || rawPath.startsWith("~") || hasUnresolvedShellReference(rawPath) || COMMAND_GLOB_CHARACTERS.test(rawPath)) {
    return false;
  }
  const relativePath = allowedRootRelativePath(request, rawPath);
  return relativePath !== undefined && relativePath !== "." && relativePath !== ".git" && !relativePath.startsWith(".git/");
}

function builtinApprovalReason(trackedRemoval: string | undefined, runnerVariable: string | undefined): string | undefined {
  if (trackedRemoval) {
    return `Removing '${redactSensitiveText(trackedRemoval)}' would delete files git tracks in this project.`;
  }
  if (runnerVariable) {
    return `Setting ${runnerVariable} can redirect which programs later segments run, or how they load.`;
  }
  return undefined;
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
  const script = localScriptExecutionFromSegment(segment);
  return script && written.has(resolve(base, script.rawPath)) ? `This command also writes '${redactSensitiveText(script.rawPath)}', so GuardMe cannot inspect what the script will run.` : undefined;
}

const HARMLESS_SHELL_SEGMENT_RULE: MatchedRule = {
  category: "defaultProjectPolicy",
  source: { kind: "builtin", label: "harmless shell built-in or project script" },
  actions: ["shell"],
  reason: "set with arguments, echo/printf without a file redirect, test on project paths, cd into the project, and in-project script runs need no allow rule.",
};

// Every real file write in the whole command keeps its path checks, even
// when the executable is an otherwise harmless built-in.
function commandWritesPaths(command: CommandClassification | undefined): boolean {
  return command?.pathAccesses.some((access) => access.action !== "read" && access.action !== "list" && !isNullOutputAccess(access)) ?? false;
}

function isNullOutputAccess(access: CommandPathAccess): boolean {
  return access.action === "write" && isNullOutputSink(access.rawPath);
}

// Prefer the checked target for the project/scratch boundary. Legacy script
// invocations without a mapped operand still go through their separate
// normalized read and inspection in the guard before execution.
function allowedRootRelativePath(request: PolicyRequest, rawPath: string): string | undefined {
  const target = request.targets.find((candidate): candidate is PathTarget => candidate.kind === "path" && candidate.raw === rawPath);
  const fallback: PathTarget = request.shellDirectory ? { kind: "path", raw: rawPath, absolutePath: resolve(request.shellDirectory, rawPath) } : { kind: "path", raw: rawPath };
  const path = normalizedPathFromTarget(target ?? fallback, request.cwd);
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
  const [name = "", ...args] = segment.argv;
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
  const token = nativeExecutableCandidate(segment);
  return token !== undefined && nativeExecutables.includes(token);
}

// `export NAME=value` is harmless except for names that change which program
// later segments run or what it loads. The denyCommands defaults catch these
// names only as the first export argument; this catches any position and the
// rest of the list. Prefix assignments (`PATH=$PWD/node_modules/.bin:$PATH npm
// test`) stay allowed: they reach one command whose own rule still applies.
function runnerVariableAssignment(segment: ExecutableCommandSegment): string | undefined {
  const [name, ...args] = segment.argv;
  if (name !== "export") return undefined;
  const names = args.filter(isEnvAssignment).map((token) => token.slice(0, token.indexOf("=")));
  return names.find(isRunnerVariable);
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
  const tokens = segment.argv;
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

// A simple leaf-only removal glob cannot traverse a matched entry. Keep
// the scratch waiver only when its requested literal parent is the checked
// parent, not when a different spelling of the literal pattern is in scratch.
function isScratchRemovalGlob(path: NormalizedPolicyPath, scratchRoots: readonly string[]): boolean {
  const requested = resolve(path.absolutePath);
  if (requested !== path.canonicalPath || hasUnresolvedShellReference(path.rawPath) ||
    toPosixPath(path.absolutePath).split("/").includes("..") || toPosixPath(path.absolutePath).endsWith("/")) {
    return false;
  }
  const leaf = basename(requested);
  const directory = dirname(requested);
  // A mandatory non-dot character prevents matching either dot entry.
  return /^[\w.*?-]+$/u.test(leaf) && /[\w-]/u.test(leaf) && !COMMAND_GLOB_CHARACTERS.test(directory) &&
    scratchRoots.some((root) => isPathInside(root, directory));
}

// Each path is judged by its own access: the read source of `cat /etc/hosts >
// /tmp/out` is a system read, only the redirect target is a write.
function isUnattendedTarget(
  segment: ExecutableCommandSegment,
  raw: string,
  request: PolicyRequest,
  policy: MergedGuardMePolicyConfig,
): boolean {
  const accessActions = segment.classification.pathAccesses.filter((access) => access.rawPath === raw).map((access) => access.action);
  const actions = accessActions.length > 0 ? accessActions : [segment.action];
  if (actions.every((action) => action === "read" || action === "list")) {
    return true;
  }
  if (raw === "" || raw.startsWith("~") || raw.includes("$")) {
    return false;
  }
  const targets = request.targets.filter((target): target is PathTarget => target.kind === "path" && target.raw === raw);
  return targets.length > 0 && targets.every((target) => {
    const path = normalizedPathFromTarget(target, request.cwd);
    return allowsUnattendedMutation(path, actions, policy, request.scratchRoots ?? []);
  });
}

function allowsUnattendedMutation(
  path: NormalizedPolicyPath,
  actions: readonly PolicyAction[],
  policy: MergedGuardMePolicyConfig,
  scratchRoots: readonly string[],
): boolean {
  if (COMMAND_GLOB_CHARACTERS.test(path.rawPath)) {
    return actions.every((action) => action === "delete") && isScratchRemovalGlob(path, scratchRoots);
  }
  if (path.isInsideProject) {
    return path.projectRelativePath !== undefined && path.projectRelativePath !== ".";
  }
  return actions.every((action) => action === "read" || action === "list" || firstPathAllow(policy, { ...path, action }, action) !== undefined);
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
 * A recursive content search rooted outside the project that would pass a
 * protected location (`rg token ~/.config` reaching `~/.config/gh/**`) needs
 * approval; a reviewed exact whole-command allow counts as sign-off.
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
    if (!path.recursiveSearch || path.isInsideProject) {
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

function directoryChangeDenial(
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
): PolicyDecision | undefined {
  if (command && paths.some(isUnprovenDirectoryChange)) {
    return hardPathIdentityDenial(request, "directory change path", "The logical directory change destination cannot be verified against the checked path.");
  }
  return undefined;
}

function isUnprovenDirectoryChange(path: NormalizedPolicyPath): boolean {
  if (!path.directoryChange) {
    return false;
  }
  if (COMMAND_GLOB_CHARACTERS.test(path.rawPath) || hasUnresolvedShellReference(path.rawPath)) {
    return true;
  }
  // Logical shell cd can reduce a parent step before following a link.
  return toPosixPath(path.absolutePath).split("/").includes("..") &&
    (!path.exists || resolve(path.absolutePath) !== path.canonicalPath);
}

// A closing bracket or brace alone cannot start a pathname expansion.
const SHELL_READ_PATTERN_START = /[*?[{]/u;

function processEnvironmentReadDenial(
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
  commandCandidates: readonly string[],
): PolicyDecision | undefined {
  const readsContent = (path: NormalizedPolicyPath) => pathReadsContent(path, request.action, command);
  if (paths.some((path) => canReadProcessEnvironment(path) && readsContent(path))) {
    return hardPathIdentityDenial(request, "process environment path", "Reading Linux process or thread environment files is not permitted.");
  }
  if (command && paths.some((path) => SHELL_READ_PATTERN_START.test(path.rawPath) && readsContent(path))) {
    return hardPathIdentityDenial(request, "unresolved read pattern", "A shell read pattern has unverified file targets. Use concrete paths instead.");
  }
  if (commandCandidates.some(hasUnverifiedCutInput)) {
    return hardPathIdentityDenial(request, "unverified reader", "GuardMe cannot verify the file inputs of cut. Use a guarded file reader instead.");
  }
  return undefined;
}

function hasUnverifiedCutInput(candidate: string): boolean {
  const words = tokenizeShellCommand(candidate);
  // The classifier does not inventory cut operands. Only the standalone
  // version query proves this candidate has no file input.
  return basename(words[0] ?? "") === "cut" && !(words.length === 2 && words[1] === "--version");
}

function canReadProcessEnvironment(path: NormalizedPolicyPath): boolean {
  const names = [path.rawPath, path.absolutePath, path.canonicalPath];
  return names.some(isProcessEnvironmentPath) || (path.recursiveSearch === true && names.some(isProcessEnvironmentSearchRoot));
}

function hardPathIdentityDenial(request: PolicyRequest, label: string, reason: string): PolicyDecision {
  const rule: MatchedRule = { category: "hardDeny", source: { kind: "builtin", label }, reason };
  return denyDecision(request, "hard-denied", formatProtectedRuleReason(rule, reason), [rule], true, "path-protected");
}

function pathReadsContent(path: NormalizedPolicyPath, requestAction: PolicyAction, command: CommandClassification | undefined): boolean {
  if (path.existenceCheck) {
    return false;
  }
  const action = path.action ?? requestAction;
  // A package-manifest read also carries directoryChange; it is still a read.
  if (action === "read") {
    return true;
  }
  if (!command) {
    // Pi edit can read the original to reconstruct the proposed content.
    return action === "edit";
  }
  const accesses = command.pathAccesses.filter((access) => access.rawPath === path.rawPath && !access.existenceOnly);
  return accesses.some((access) => access.action === "read") ||
    (accesses.some((access) => access.action === "edit") && hasShellContentEdit(command, path.rawPath));
}

// The current classifier distinguishes in-place sed content edits from
// metadata-only edit actions. Use the segment so a mixed command retains both.
function hasShellContentEdit(command: CommandClassification, rawPath: string): boolean {
  return extractExecutableCommandSegments(command.rawCommand).some((segment) =>
    segment.matchedPatterns.includes("sed -i") &&
    segment.classification.pathAccesses.some((access) => access.rawPath === rawPath && access.action === "edit"));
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


function firstMatchingExactSegmentCommandRule(
  rules: readonly SourcedGuardMeRule[],
  segment: ExecutableCommandSegment,
): SourcedGuardMeRule | undefined {
  return firstMatchingExactCommandRuleForCandidates(rules, segment.allowCandidates);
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
  acceptsPattern: (pattern: string) => boolean = () => true,
): SourcedGuardMeRule | undefined {
  const spellings = candidates.map(commandSeparatorSpelling);
  return rules.find(({ pattern }) => {
    if (!acceptsPattern(pattern)) return false;
    const regex = commandGlobToRegExp(commandSeparatorSpelling(pattern));
    return spellings.some((candidate) => regex.test(candidate));
  });
}

function firstMatchingExactCommandRuleForCandidates(
  rules: readonly SourcedGuardMeRule[],
  candidates: readonly string[],
): SourcedGuardMeRule | undefined {
  return firstMatchingCommandRuleForCandidates(rules, candidates, (pattern) => !hasCommandGlob(pattern));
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
    command: segment.originalText,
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

export function hasCommandGlob(pattern: string): boolean {
  return /[*?]/u.test(pattern);
}

function normalizeCommandText(command: string): string {
  return command.trim();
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
  return new RegExp(`^${source}$`, "s");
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

function inspectionReviewDecision(request: PolicyRequest, reason: string | undefined, warnedFingerprints: ReadonlySet<string> | undefined): PolicyDecision {
  const review = { ...request, reasonCode: "inspection-review" };
  const fingerprint = createPolicyFingerprint(review);
  const base = {
    action: request.action,
    risk: "dangerous" as const,
    reason: reason ?? "GuardMe requires review of program input it could not inspect.",
    matchedRules: [], fingerprint, reasonCode: "inspection-review" as const,
    recommendation: "Confirm the uninspected program for this call only, or provide an inspectable source.",
  };
  return warnedFingerprints?.has(fingerprint)
    ? { ...base, outcome: "needs-user-decision", prompt: true, choices: ["allow-once", "deny-once"] }
    : { ...base, outcome: "coach", block: true, guidance: "Retry unchanged to request fresh, one-call human consent." };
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
  return [path.rawPath, path.inputPath, path.projectRelativePath, path.absolutePath, path.canonicalPath]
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

function normalizedPathFromTarget(target: PathTarget, cwd: string): NormalizedPolicyPath {
  const projectRoot = target.projectRoot ?? resolve(cwd);
  const inputPath = stripPiPathPrefix(target.raw);
  const absolutePath = target.absolutePath ?? target.canonicalPath ?? resolve(projectRoot, inputPath);
  const canonicalPath = target.canonicalPath ?? absolutePath;
  // Mapper flags may make a path more restrictive, but cannot move the checked object into the project.
  const isInsideProject = target.isInsideProject !== false && isPathInside(projectRoot, canonicalPath);
  const projectRelativePath = isInsideProject ? toPosixPath(relative(projectRoot, canonicalPath) || ".") : undefined;

  return {
    rawPath: target.raw,
    inputPath,
    absolutePath,
    canonicalPath,
    projectRoot,
    projectRelativePath,
    exists: target.exists ?? false,
    isInsideProject,
    hadTraversal: target.hadTraversal ?? false,
    ...(target.discovery ? { discovery: true } : {}),
    ...(target.existenceCheck ? { existenceCheck: true } : {}),
    ...(target.directoryChange ? { directoryChange: true } : {}),
    ...(target.recursiveSearch ? { recursiveSearch: true, searchIncludesHidden: target.searchIncludesHidden ?? true } : {}),
    ...(target.action ? { action: target.action } : {}),
  };
}

