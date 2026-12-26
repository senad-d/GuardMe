import { createHash } from "node:crypto";
import { basename, dirname, isAbsolute, relative, resolve } from "node:path";

import type { MergedGuardMePolicyConfig, SourcedGuardMePathRule, SourcedGuardMeRule } from "../config/merge-policy.ts";
import {
  PATH_POLICY_ACTIONS,
  type MatchedRule,
  type PathPolicyAction,
  type PathTarget,
  type PolicyAction,
  type CoachPolicyDecision,
  type NeedsUserDecisionPolicyDecision,
  type PolicyDecision,
  type PolicyReasonCode,
  type PolicyRequest,
  type RiskLevel,
  type ShellArgument,
  type TrackedPath,
  type UnapprovedSegment,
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
import { commandArguments } from "./global-options.ts";
import { type NormalizedPolicyPath, anyChildOfPolicyPath, holdsRulePath, isAnchoredPolicyPathPattern, isPathInside, policyPatternMatcher, isProcessEnvironmentPath, isProcessEnvironmentSearchRoot, matchPolicyPathPattern, namedPart, mayBeProcessEnvironmentPath, namesRulePath, stripPiPathPrefix, toPosixPath } from "./paths.ts";
import { isHarmlessShellSegment } from "./harmless-segments.ts";
import { GLOB_START, protectedRuleUnderRoot, ruleBase } from "./recursive-search.ts";
import { redactSensitiveText } from "./redact.ts";
import { SHARED_TEMP_ROOTS } from "./shell-target-facts.ts";
import { type SecretNaming, credentialFolder, isProtectedEnvFileSegment, mayNameHiddenSecret, secretNaming } from "./sensitive-paths.ts";
import type { ShellWord } from "./shell-words.ts";
import { stripTrailingSlashes } from "./text-utils.ts";
import { changesContent, fileWrites } from "./written-files.ts";

export interface EvaluatePolicyRequestOptions {
  readonly policy: MergedGuardMePolicyConfig;
  readonly request: PolicyRequest;
  readonly commandClassification?: CommandClassification;
  readonly warnedFingerprints?: ReadonlySet<string>;
  readonly packageDefaultsAfterInputReview?: boolean;
  readonly afterReview?: boolean;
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

const OWN_REMOVAL_RULE: MatchedRule = {
  category: "hardDeny", source: { kind: "builtin", label: "GuardMe package" }, reason: "Only a person can take GuardMe out of Pi.",
};

export const ASK_BY_RETRY =
  "To ask the user, retry this exact call unchanged: GuardMe then opens its approval prompt where one can be shown. Only when the retry is refused, ask the user for a narrow allowCommands rule.";

export function evaluatePolicyRequest(options: EvaluatePolicyRequestOptions): PolicyDecision {
  const { request } = options;
  const command = options.commandClassification ?? (request.command ? classifyShellCommand(request.command) : undefined);
  const submitted = command?.inspectionError !== "limit" && request.originalCommand && request.originalCommand !== request.command
    ? classifyShellCommand(request.originalCommand) : undefined;
  const ordinary = evaluateOrdinaryPolicyRequest(options, submitted?.inspectionError === "limit" ? submitted : command);
  if (ordinary.outcome === "deny" || options.afterReview) return ordinary;
  if (command?.review || request.reviewMode === "once") {
    const review = inspectionReviewDecision(request, command?.review?.reason ?? request.policyMissingReason, options.warnedFingerprints);
    return command?.review?.needsPerson ? { ...review, matchedRules: [OWN_REMOVAL_RULE] } : review;
  }
  if (command?.uncheckedRuntimeOperands || (submitted?.uncheckedRuntimeOperands && !request.runtimeFilesListed)) {
    return inspectionReviewDecision(request, UNCHECKED_FILES_REASON, options.warnedFingerprints);
  }
  return ordinary;
}

const UNCHECKED_FILES_REASON =
  "GuardMe cannot check which files this command gets at run time (`xargs`, `find -exec`). List the files first and name them in the command, or search with `rg` or `grep -r`.";

function evaluateOrdinaryPolicyRequest(options: EvaluatePolicyRequestOptions, command: CommandClassification | undefined): PolicyDecision {
  const { policy, request } = options;
  if (command?.hardDenied || command?.inspectionError === "limit") {
    const namedByRule = (command.inspectionError === "source" && command.unresolvedChildren?.length) || command.matchedPatterns.some((pattern) => pattern.endsWith(" capability"));
    const visibleDeny = namedByRule ? firstMatchingCommandRuleForCandidates(policy.denyCommands, requestCommandDenyCandidates(request)) : undefined;
    const rule = visibleDeny ? matchedRule(visibleDeny) : hardDenyMatchedRule(command);
    return denyDecision(request, "hard-denied", visibleDeny?.reason ?? command.reason, [rule], true, request.reasonCode ?? "hard-denied-command");
  }

  const commandCandidates = requestCommandDenyCandidates(request);
  const pathTargets = request.targets.filter((target): target is PathTarget => target.kind === "path");
  const normalizedPaths = pathTargets.map((target) => withCommandAccessFlags(normalizedPathFromTarget(target, request.cwd), command));
  const identityDenial = processEnvironmentReadDenial(request, normalizedPaths, command)
    ?? directoryChangeDenial(request, normalizedPaths, command);
  if (identityDenial) {
    return identityDenial;
  }

  const commandDeny = firstMatchingCommandRuleForCandidates(policy.denyCommands, commandCandidates);
  if (commandDeny) {
    return denyDecision(request, "medium", commandDeny.reason ?? `Command denied by ${commandDeny.source.kind} policy.`, [matchedRule(commandDeny)], false);
  }

  return evaluatePathsAndSegments(options, command, [...normalizedPaths, ...unresolvedRedirects(request, command)]);
}

function unresolvedRedirects({ cwd }: PolicyRequest, command: CommandClassification | undefined): readonly NormalizedPolicyPath[] {
  return (command?.pathAccesses ?? []).flatMap(({ unresolvedRedirect, rawPath, action, byVariable }) =>
    unresolvedRedirect ? [{ ...normalizedPathFromTarget({ kind: "path", raw: rawPath, isInsideProject: false, ...(byVariable ? { byVariable } : {}) }, cwd), action, fileRedirect: true as const, unresolvedRedirect: true as const }] : []);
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
  const entered = directPaths.filter((path) => path.fromEnteredFolder);
  const typed = (path: NormalizedPolicyPath) => !path.fromEnteredFolder;
  const denial = namedPathDenial(policy, request, directPaths.filter(typed), normalizedPaths.filter(typed))
    ?? zeroAccessArgumentDenial(policy, request)
    ?? withLinkDoubt(namedPathDenial(policy, request, entered, entered), entered)
    ?? unclassifiedArgumentDenial(policy, request)
    ?? unverifiedPatternDenial(policy, request, normalizedPaths, command)
    ?? reachedPathDenial(policy, request)
    ?? partialTreeDenial(policy, request);
  if (denial) {
    return denial;
  }

  const discoveryDecision = discoveryTraversalDecision(policy, request, discoveryPaths, options.warnedFingerprints);
  if (discoveryDecision) {
    return discoveryDecision;
  }

  const doubt = options.afterReview ? undefined : pathDoubt(policy, request, normalizedPaths, command);
  if (doubt) {
    return inspectionReviewDecision(request, doubt, options.warnedFingerprints);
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

function withLinkDoubt(denial: PolicyDecision | undefined, paths: readonly NormalizedPolicyPath[]): PolicyDecision | undefined {
  const doubt = paths.find(({ linkDoubt }) => linkDoubt !== undefined)?.linkDoubt;
  return denial && doubt ? { ...denial, reason: `${denial.reason} ${doubt}` } : denial;
}

function namedPathDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest, directPaths: readonly NormalizedPolicyPath[], gatedPaths: readonly NormalizedPolicyPath[]): PolicyDecision | undefined {
  const credentialPathDenial = firstCredentialLikePathDenial(policy, directPaths, request.action, request.command !== undefined);
  if (credentialPathDenial) {
    return denyDecision(request, "hard-denied", credentialPathDenial.reason + reachedFile(request, credentialPathDenial.path), [credentialPathDenial.matchedRule], true);
  }

  const hardPathDenial = firstHardPathDenial(policy, directPaths, request.action);
  if (hardPathDenial) {
    return denyDecision(request, "hard-denied", hardPathDenial.reason + reachedFile(request, hardPathDenial.path), [matchedRule(hardPathDenial.rule)], true);
  }

  const pathDeny = firstMatchingPathRule(policy.denyPaths, directPaths, request.action);
  if (pathDeny) {
    const denied = directPaths.find((path) => firstMatchingPathRule([pathDeny], [path], request.action));
    return denyDecision(request, "medium", (pathDeny.reason ?? `Path denied by ${pathDeny.source.kind} policy.`) + reachedFile(request, denied && shownPath(denied)), [matchedRule(pathDeny)], false);
  }

  return folderContentsDenial(policy, request, directPaths) ?? firstOutsidePathDefaultDenial(policy, request, gatedPaths);
}

function folderContentsDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest, paths: readonly NormalizedPolicyPath[]): PolicyDecision | undefined {
  for (const path of paths) {
    const action = path.action ?? request.action;
    if (action === "list" || action === "shell" || path.existenceCheck || path.directoryChange || path.fileRedirect) continue;
    const entry = anyChildOfPolicyPath(path);
    const hard = firstHardPathDenial({ ...policy, zeroAccessPaths: [] }, [entry], request.action);
    const rule = hard?.rule ?? firstMatchingPathRule(policy.denyPaths, [entry], request.action);
    if (rule && !(rule.source.kind === "builtin" && changesOnlyItself(request, path.rawPath))) {
      const reason = `${rule.reason ?? "Path is protected by GuardMe policy."} '${redactSensitiveText(shownPath(path))}' holds what '${rule.pattern}' protects.`;
      return denyDecision(request, hard ? "hard-denied" : "medium", reason, [matchedRule(rule)], hard !== undefined);
    }
  }
  return undefined;
}

const CHANGE_NO_CONTENT: ReadonlySet<string> = new Set(["chgrp", "chmod", "chown", "mkdir", "touch"]);

function changesOnlyItself({ command = "" }: PolicyRequest, rawPath: string): boolean {
  const users = extractExecutableCommandSegments(command).filter(({ argv }) => argv.includes(rawPath));
  return users.length > 0 && users.every(({ commandName = "" }) => CHANGE_NO_CONTENT.has(commandName));
}

function unclassifiedArgumentDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest): PolicyDecision | undefined {
  if (policy.denyPaths.length === 0 && policy.protectedCredentialPaths.length === 0) return undefined;
  for (const argument of differentPlaces(unjudgedArguments(request))) {
    const path: NormalizedPolicyPath = { ...normalizedPathFromTarget(argument, request.cwd), inputPath: "", action: "read" };
    const paths = argument.folderAllowed || argument.folderNamed ? [path] : [path, anyChildOfPolicyPath(path)];
    const named = (rules: readonly SourcedGuardMePathRule[], anyAction: boolean) =>
      firstMatchingPathRule(rules.filter(({ pattern }) => path.exists || isAnchoredPolicyPathPattern(pattern)), paths, "read", anyAction);
    const credential = named(policy.protectedCredentialPaths, true);
    const rule = credential ?? named(policy.denyPaths, false);
    if (rule) return unclassifiedArgumentDecision(request, argument, rule, credential !== undefined);
  }
  return undefined;
}

function unclassifiedArgumentDecision(request: PolicyRequest, argument: ShellArgument, rule: SourcedGuardMePathRule, credential: boolean): PolicyDecision {
  const file = GLOB_START.test(argument.raw) ? argument.absolutePath : argument.raw;
  const fallback = credential ? "Credential-like path is protected." : `Path denied by ${rule.source.kind} policy.`;
  return denyDecision(request, credential ? "hard-denied" : "medium", (rule.reason ?? fallback) + reachedFile(request, file), [matchedRule(rule)], credential);
}

function unverifiedPatternDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest, paths: readonly NormalizedPolicyPath[], command: CommandClassification | undefined): PolicyDecision | undefined {
  const patterns = new Set(command ? unverifiedReadPatterns(request, paths, command).map(({ rawPath }) => rawPath) : []);
  const isUnread = ({ raw, folderAllowed }: ShellArgument) => patterns.has(raw) || (command?.unresolvedChildren !== undefined && !folderAllowed && GLOB_START.test(raw));
  const files = (request.shellArguments ?? []).filter((file) => file.exists && isUnread(file))
    .map((file): NormalizedPolicyPath => ({ ...normalizedPathFromTarget(file, request.cwd), rawPath: file.absolutePath ?? file.raw, inputPath: "", action: "read" }));
  return namedPathDenial(policy, request, files, []);
}

function reachedPathDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest): PolicyDecision | undefined {
  const reached = request.reached ?? [];
  if (reached.length === 0) return undefined;
  const projectRoot = reached[0]?.projectRoot ?? resolve(request.cwd);
  const judge = reachedPathJudge(policy, request, projectRoot);
  for (const target of reached) {
    const denial = judge(target);
    if (denial) return denial;
  }
  return undefined;
}

function filteredPathPolicy(policy: MergedGuardMePolicyConfig, includes: (pattern: string) => boolean): MergedGuardMePolicyConfig {
  const keep = <Rule extends SourcedGuardMePathRule>(rules: readonly Rule[]) => rules.filter(({ pattern }) => includes(pattern));
  return {
    ...policy, zeroAccessPaths: keep(policy.zeroAccessPaths), protectedCredentialPaths: keep(policy.protectedCredentialPaths),
    readOnlyPaths: keep(policy.readOnlyPaths), noDeletePaths: keep(policy.noDeletePaths), denyPaths: keep(policy.denyPaths),
  };
}

function reachedPathJudge(policy: MergedGuardMePolicyConfig, request: PolicyRequest, projectRoot: string): (target: PathTarget) => PolicyDecision | undefined {
  const placedPolicy = filteredPathPolicy(policy, (pattern) => ruleBase(pattern, projectRoot) !== undefined);
  const fixedPolicy = filteredPathPolicy(policy, (pattern) => /^[/~]/u.test(pattern.trim()));
  const patternsOf = (rules: MergedGuardMePolicyConfig) =>
    [...rules.zeroAccessPaths, ...rules.protectedCredentialPaths, ...rules.readOnlyPaths, ...rules.noDeletePaths, ...rules.denyPaths].map(({ pattern }) => pattern);
  const protects = policyPatternMatcher(patternsOf(policy), projectRoot);
  const protectsPlace = policyPatternMatcher(patternsOf(placedPolicy), projectRoot);
  const protectsFixedPlace = policyPatternMatcher(patternsOf(fixedPolicy), projectRoot);
  let byName: readonly ((candidates: readonly string[]) => boolean)[] | undefined;
  const keepsItsRules = (canonical: string, candidates: readonly string[], landings: readonly string[]) => {
    if (protectsPlace(candidates) || (SECRET_NAME.test(canonical) && !landings.every((landing) => SECRET_NAME.test(toPosixPath(landing))))) return false;
    byName ??= patternsOf(policy).filter((pattern) => ruleBase(pattern, projectRoot) === undefined).map((pattern) => policyPatternMatcher([pattern], projectRoot));
    const landed = landings.map((landing) => candidatesOf(toPosixPath(landing)));
    return byName.every((matches) => !matches(candidates) || landed.every((names) => matches(names)));
  };
  const allowing = new Map<PolicyAction, (candidates: readonly string[]) => boolean>();
  const allows = (action: PolicyAction, candidates: readonly string[]) => {
    const known = allowing.get(action);
    const matcher = known ?? policyPatternMatcher(
      policy.allowPaths.filter(({ actions }) => !actions?.length || (isPathRuleAction(action) && actions.includes(action))).map(({ pattern }) => pattern), projectRoot);
    if (!known) allowing.set(action, matcher);
    return matcher(candidates);
  };
  const inside = `${stripTrailingSlashes(toPosixPath(projectRoot))}/`;
  const candidatesOf = (canonical: string) => canonical.startsWith(inside) ? [canonical, canonical.slice(inside.length)] : [canonical];
  const newTrees = new Map<string, boolean>();
  const isNewTree = (root: string | undefined) => {
    if (root === undefined) return false;
    const known = newTrees.get(root);
    if (known !== undefined) return known;
    const folder = toPosixPath(root);
    const plain = !SECRET_NAME.test(`${folder}/`) && !protects([...candidatesOf(folder), ...candidatesOf(`${folder}/\0`)]);
    newTrees.set(root, plain);
    return plain;
  };
  return (target) => {
    const canonical = toPosixPath(target.canonicalPath ?? target.absolutePath ?? "");
    const isInside = target.isInsideProject === true && canonical.startsWith(inside);
    const candidates = isInside ? candidatesOf(canonical) : [canonical];
    const action = target.action ?? request.action;
    const changesOwnFolder = PATH_MUTATION_ACTIONS.has(action) && canonical.startsWith(`${inside}.pi/`);
    const waived = !changesOwnFolder && (target.byPlace === true || isNewTree(target.fresh));
    const gated = !isInside && PATH_MUTATION_ACTIONS.has(action) && !allows(action, candidates);
    const wholeProjectRead = target.wholeProject === true && action === "read";
    if (wholeProjectRead && !protectsFixedPlace(candidates)) return undefined;
    if (!wholeProjectRead && !shouldJudgeReached(target, action, { canonical, candidates, waived, gated }, { protects, protectsPlace, keepsItsRules })) return undefined;
    if (isInside && DELETE_LIKE_ACTIONS.has(action) && canonical.split("/").includes("node_modules")) return undefined;
    const { fresh: _fresh, ...judged } = normalizedPathFromTarget(target, request.cwd);
    const path: NormalizedPolicyPath = { ...judged, inputPath: "", ...(waived ? { fresh: target.fresh ?? canonical } : {}) };
    const pathPolicy = waived ? placedPolicy : policy;
    return namedPathDenial(wholeProjectRead ? fixedPolicy : pathPolicy, request, [path], [path]);
  };
}

function shouldJudgeReached(
  target: PathTarget, action: PolicyAction,
  { canonical, candidates, waived, gated }: { canonical: string; candidates: readonly string[]; waived: boolean; gated: boolean },
  { protects, protectsPlace, keepsItsRules }: {
    protects: (candidates: readonly string[]) => boolean;
    protectsPlace: (candidates: readonly string[]) => boolean;
    keepsItsRules: (canonical: string, candidates: readonly string[], landings: readonly string[]) => boolean;
  },
): boolean {
  const named = !waived && (SECRET_NAME.test(canonical) || (target.bulk !== true && SECRET_WORD.test(canonical)));
  if (!gated && !named && !(waived ? protectsPlace : protects)(candidates)) return false;
  return waived || action !== "read" || !target.landsAt?.length || !keepsItsRules(canonical, candidates, target.landsAt);
}

const SECRET_NAME = /(?:^|\/)\.(?:env|npmrc|pypirc|netrc|ssh|gnupg|1password|aws|azure)|\.config\/gcloud|\.docker\/config\.json/iu;
const SECRET_WORD = /credential|secret|token/iu;

function partialTreeDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest): PolicyDecision | undefined {
  for (const target of request.partialTrees ?? []) {
    const path = normalizedPathFromTarget(target, request.cwd);
    const action = path.action ?? request.action;
    const hard = [
      ...policy.zeroAccessPaths, ...policy.protectedCredentialPaths,
      ...(PATH_MUTATION_ACTIONS.has(action) ? policy.readOnlyPaths : []),
      ...(DELETE_LIKE_ACTIONS.has(action) ? policy.noDeletePaths : []),
    ];
    const soft = policy.denyPaths.filter(({ actions }) => !actions?.length || (isPathRuleAction(action) && actions.includes(action)));
    const holds = ({ pattern }: SourcedGuardMePathRule) => {
      const base = ruleBase(pattern, path.projectRoot);
      return base !== undefined && (isPathInside(path.canonicalPath, base) || isPathInside(path.absolutePath, base));
    };
    const rule = hard.find(holds) ?? soft.find(holds);
    if (rule) {
      const reason = `${rule.reason ?? "Path is protected by GuardMe policy."} '${redactSensitiveText(shownPath(path))}' holds what '${rule.pattern}' protects, and GuardMe could not check every file in it.`;
      return denyDecision(request, hard.includes(rule) ? "hard-denied" : "medium", reason, [matchedRule(rule)], hard.includes(rule));
    }
  }
  return undefined;
}

function unjudgedArguments(request: PolicyRequest): readonly ShellArgument[] {
  const known = unjudgedByRequest.get(request);
  if (known) return known;
  const { shellArguments = [], command } = request;
  const judged = new Set(request.targets.flatMap((target) => target.kind === "path" ? [target.raw] : []));
  let found = shellArguments;
  if (shellArguments.length > 0 && judged.size > 0 && command) {
    const owners = new Map<ShellWord, ExecutableCommandSegment>();
    for (const segment of extractExecutableCommandSegments(command)) {
      for (const word of segment.invocation.words) owners.set(word, segment);
    }
    const open = new Set([...owners].flatMap(([word, { classification }]) =>
      classification.pathAccesses.some(({ rawPath }) => rawPath === word.value) ? [] : [word.value]));
    found = shellArguments.filter(({ raw }) => !judged.has(raw) || open.has(raw));
  }
  unjudgedByRequest.set(request, found);
  return found;
}

function differentPlaces(shellArguments: readonly ShellArgument[]): readonly ShellArgument[] {
  const places = new Map<string, ShellArgument>();
  for (const argument of shellArguments) {
    const { raw, absolutePath, canonicalPath, exists, isInsideProject, folderAllowed, folderNamed, recursiveSearch, searchIncludesHidden } = argument;
    const place = absolutePath === undefined ? raw : `${absolutePath}\0${canonicalPath}`;
    const key = [place, exists, isInsideProject, folderAllowed, folderNamed, recursiveSearch, searchIncludesHidden, /\s/u.test(raw)].join("\0");
    if (!places.has(key)) places.set(key, argument);
  }
  return [...places.values()];
}

const unjudgedByRequest = new WeakMap<PolicyRequest, readonly ShellArgument[]>();

function shownPath(path: NormalizedPolicyPath): string {
  return path.fromEnteredFolder ? path.projectRelativePath ?? path.canonicalPath : path.rawPath;
}

function reachedFile({ command, originalCommand = command }: PolicyRequest, file: string | undefined): string {
  return !file || originalCommand === undefined || originalCommand.includes(file) ? "" : ` The command reaches '${redactSensitiveText(file)}'.`;
}

export function scriptFindingDecision(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  severity: "hard" | "dangerous" | "unclear",
  reason: string,
  marker: string,
  warnedFingerprints?: ReadonlySet<string>,
): PolicyDecision {
  const signOff = severity !== "hard" && request.command ? firstMatchingExactWholeCommandAllowRule(policy.allowCommands, request.command) : undefined;
  if (signOff) {
    return allowDecision(request, "Interpreter script approved by an exact allowCommands rule.", [matchedRule(signOff)]);
  }
  const rule: MatchedRule = {
    category: severity === "unclear" ? "dangerousCommands" : "hardDeny",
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
    (decision.outcome === "needs-user-decision" || decision.outcome === "coach") &&
    decision.risk !== "hard-denied" &&
    !decision.matchedRules.some((rule) => AGENT_AUTO_APPROVAL_DENIED_RULE_CATEGORIES.has(rule.category)) &&
    !(decision.reasonCode && AGENT_AUTO_APPROVAL_DENIED_REASON_CODES.has(decision.reasonCode))
  );
}

export function askInsteadOfCoaching(decision: CoachPolicyDecision): NeedsUserDecisionPolicyDecision {
  const { block: _block, guidance: _guidance, ...rest } = decision;
  return { ...rest, outcome: "needs-user-decision", prompt: true, choices: decision.reasonCode === "inspection-review" ? ["allow-once", "deny-once"] : USER_DECISIONS };
}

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
  const open = options.afterReview ? result.failures.filter((failure) => !isCoveredByReview(failure)) : result.failures;
  const failures = packageDefaultsAfterInputReview ? open.filter(({ kind }) => kind !== "policy-missing") : open;
  if (failures.length === 0) {
    return allowDecision(request, commandSegmentsAllowedReason(segments, commandText), dedupeMatchedRules(result.matchedAllows));
  }

  return commandSegmentFailureDecision(request, failures, warnedFingerprints);
}

function isCoveredByReview({ segment: { classification }, matchedRules }: CommandSegmentFailure): boolean {
  const isUnread = classification.inspectionError === "source" ||
    classification.pathAccesses.some(({ rawPath, unresolvedRedirect }) => unresolvedRedirect || hasUnresolvedShellReference(rawPath));
  return isUnread && !matchedRules.some(({ category, source }) => category === "dangerousCommands" && source.label !== CLASSIFIER_LABEL);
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
  const wildcardOrExactAllow = firstSegmentAllow(policy.allowCommands, segment);
  const builtinReason = segmentReviewReason(segment, request, command, packageDefaultsAfterInputReview);
  if (!exactAllow && builtinReason) {
    return { failure: builtinApprovalFailure(request, segment, builtinReason, failureIndex) };
  }
  const isHarmlessGit = isHarmlessGitCall(segment, request);
  const projectScopedDelete = isHarmlessGit || isUnattendedPathMutation(segment, request, policy);
  const matchedDanger = firstMatchingCommandRuleForCandidates(policy.dangerousCommands, segment.matchCandidates);
  const dangerousRule = matchedDanger?.source.kind === "builtin" && isHarmlessGit ? undefined : matchedDanger;
  const segmentRequiresExact = commandSegmentRequiresExactAllow(segment, Boolean(request.requiresExactCommandAllow), projectScopedDelete);

  const hasNoExactOrDangerousRule = !exactAllow && !dangerousRule;
  if (hasNoExactOrDangerousRule && (isHarmlessReadOnlySegment(segment, command, request) || isInspectedShellCarrier(segment, request))) {
    const wildcardAllow = request.requiresExactCommandAllow ? undefined : wildcardOrExactAllow;
    return { matchedAllow: wildcardAllow ? matchedRule(wildcardAllow) : HARMLESS_SHELL_SEGMENT_RULE, allowedSegment: segmentLabel(segment) };
  }

  if (request.requiresExactCommandAllow && hasNoExactOrDangerousRule && isUnresolvedMetadataTest(segment)) {
    return { failure: lowRiskSegmentFailure(request, segment, failureIndex) };
  }

  if (segmentRequiresApproval(segment, dangerousRule, segmentRequiresExact, exactAllow, projectScopedDelete)) {
    return { failure: dangerousSegmentFailure(request, segment, dangerousRule, command, segmentRequiresExact, failureIndex) };
  }

  const allow = compatibleSegmentRule(request, segment, exactAllow, wildcardOrExactAllow);
  return allow ? { matchedAllow: allow, allowedSegment: segmentLabel(segment) } : { failure: policyMissingSegmentFailure(request, segment, allowedSegments) };
}

function compatibleSegmentRule(
  request: PolicyRequest, segment: ExecutableCommandSegment,
  exact: ReturnType<typeof firstMatchingExactSegmentCommandRule>, wildcardOrExact: ReturnType<typeof firstSegmentAllow>,
): MatchedRule | undefined {
  const compatible = request.requiresExactCommandAllow ? exact : wildcardOrExact;
  if (compatible) return matchedRule(compatible);
  if (!request.requiresExactCommandAllow && isNativeExecutableSegment(segment, request.nativeExecutables)) return NATIVE_EXECUTABLE_RULE;
  return undefined;
}

function isHarmlessGitCall({ commandName, argv }: ExecutableCommandSegment, request: PolicyRequest): boolean {
  if (commandName !== "git") return false;
  const args = argv.slice(1);
  const [command, ...rest] = commandArguments("git", args);
  if (command === "apply" && rest.some((arg) => APPLY_REPORTS.has(arg)) && !rest.includes("--apply")) return true;
  const folder = args[0] === "-C" ? args[1] ?? "" : "";
  const isTemporary = isAbsolute(folder) && [...SHARED_TEMP_ROOTS, ...request.scratchRoots ?? []].some((root) => isPathInside(root, resolve(folder)));
  return isTemporary && (WORKTREE_CHANGES.has(command ?? "") || (command === "push" && makesOwnRemotes(request.command ?? "")));
}

function makesOwnRemotes(command: string): boolean {
  return /\bgit\b[^;&|\n]*\sinit\b/u.test(command) && !/(?<!\bfile):\/\/|[\w.-]@[\w.-]+:/u.test(command);
}

const APPLY_REPORTS: ReadonlySet<string> = new Set(["--check", "--stat", "--numstat", "--summary"]);
const WORKTREE_CHANGES: ReadonlySet<string> = new Set(["apply", "clean", "reset"]);

function segmentReviewReason(
  segment: ExecutableCommandSegment,
  request: PolicyRequest,
  command: CommandClassification | undefined,
  packageDefaultsAfterInputReview: boolean | undefined,
): string | undefined {
  const indirectFileReview = packageDefaultsAfterInputReview ? segment.classification.indirectFileReview : undefined;
  const trackedRemoval = trackedRemovalTarget(segment, request.trackedPaths);
  const runnerVariable = runnerVariableAssignment(segment);
  return indirectFileReview ?? builtinApprovalReason(trackedRemoval, runnerVariable) ?? rewrittenScriptReason(segment, command, request);
}

function firstSegmentAllow(rules: readonly SourcedGuardMeRule[], segment: ExecutableCommandSegment): SourcedGuardMeRule | undefined {
  const { allowCandidates, wildcardOnlyCandidate } = segment;
  return firstMatchingCommandRuleForCandidates(rules, allowCandidates)
    ?? (wildcardOnlyCandidate ? firstMatchingCommandRuleForCandidates(rules, [wildcardOnlyCandidate], hasCommandGlob) : undefined);
}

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
  const accesses = [...(command?.pathAccesses ?? []), ...segment.classification.pathAccesses];
  if (!accesses.every((access) => access.action === "read" || access.action === "list" || isNullOutputAccess(access) || isAllowedRootWrite(request, access.rawPath))) {
    return false;
  }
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

function rewrittenScriptReason(segment: ExecutableCommandSegment, command: CommandClassification | undefined, request: PolicyRequest): string | undefined {
  const script = localScriptExecutionFromSegment(segment);
  const changed = (command?.pathAccesses ?? []).filter(({ action }) => changesContent(action));
  if (!script || changed.length === 0) {
    return undefined;
  }
  const base = request.shellDirectory ?? request.cwd;
  const text = request.command ?? "";
  const { writes, seen } = fileWrites(text, extractExecutableCommandSegments(text));
  const unread = [...changed.filter(({ rawPath }) => !seen.has(rawPath)), ...writes.filter((write) => write.text === undefined)];
  return unread.some(({ rawPath }) => resolve(base, rawPath) === resolve(base, script.rawPath)) ? `This command also writes '${redactSensitiveText(script.rawPath)}', so GuardMe cannot inspect what the script will run.` : undefined;
}

const HARMLESS_SHELL_SEGMENT_RULE: MatchedRule = {
  category: "defaultProjectPolicy",
  source: { kind: "builtin", label: "harmless shell built-in or project script" },
  actions: ["shell"],
  reason: "set with arguments, echo/printf without a file redirect, test on project paths, cd into the project, and in-project script runs need no allow rule.",
};

function commandWritesPaths(command: CommandClassification | undefined): boolean {
  return command?.pathAccesses.some((access) => access.action !== "read" && access.action !== "list" && !isNullOutputAccess(access)) ?? false;
}

function isNullOutputAccess(access: CommandPathAccess): boolean {
  return access.action === "write" && isNullOutputSink(access.rawPath);
}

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

const METADATA_TEST_OPERATORS: ReadonlySet<string> = new Set([
  "-a", "-b", "-c", "-d", "-e", "-f", "-g", "-h", "-k", "-L", "-N", "-O", "-G", "-p", "-r", "-s", "-S", "-u", "-w", "-x",
]);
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
    reason: `${prefix}Shell segment '${segmentLabel(segment)}' tests a path GuardMe could not resolve. It only reads file metadata.`,
    matchedRules: [commandDefaultDenyRule(segment)],
    risk: "low",
  };
}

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

function runnerVariableAssignment(segment: ExecutableCommandSegment): string | undefined {
  const [name, ...args] = segment.argv;
  if (name !== "export") return undefined;
  const names = args.filter(isEnvAssignment).map((token) => token.slice(0, token.indexOf("=")));
  return names.find(isRunnerVariable);
}

const RECURSIVE_LONG_FLAG = "--recursive";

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
    reason: `${prefix}Shell segment '${segmentLabel(segment)}' requires an exact allowCommands rule or user approval. ${reason}`,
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

function isScratchRemovalGlob(path: NormalizedPolicyPath, scratchRoots: readonly string[]): boolean {
  const requested = resolve(path.absolutePath);
  if (requested !== path.canonicalPath || hasUnresolvedShellReference(path.rawPath) ||
    toPosixPath(path.absolutePath).split("/").includes("..") || toPosixPath(path.absolutePath).endsWith("/")) {
    return false;
  }
  const leaf = basename(requested);
  const directory = dirname(requested);
  return /^[\w.*?-]+$/u.test(leaf) && /[\w-]/u.test(leaf) && !COMMAND_GLOB_CHARACTERS.test(directory) &&
    scratchRoots.some((root) => isPathInside(root, directory));
}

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
    return `Shell segment '${segments[0] ? segmentLabel(segments[0]) : redactSensitiveText(commandText)}' is allowed by GuardMe command policy.`;
  }
  return `All ${segments.length} shell command segments are allowed by GuardMe command policy.`;
}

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
  const otherSegments = failures.filter((failure) => failure !== selectedFailure).map(unapprovedSegment);
  return {
    ...decision,
    ...(additionalCommandRules.length > 0 ? { additionalCommandRules } : {}),
    ...(otherSegments.length > 0 ? { otherSegments } : {}),
  };
}

function unapprovedSegment({ request, segment, risk, reason, matchedRules }: CommandSegmentFailure): UnapprovedSegment {
  return { fingerprint: createPolicyFingerprint(request), action: segment.action, risk, command: segmentLabel(segment), reason, matchedRules };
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

function discoveryTraversalDecision(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  discoveryPaths: readonly NormalizedPolicyPath[],
  warnedFingerprints: ReadonlySet<string> | undefined,
): PolicyDecision | undefined {
  if (discoveryPaths.length === 0) {
    return undefined;
  }

  const zero = firstMatchingPathRule(policy.zeroAccessPaths, discoveryPaths.filter(({ nameSearch }) => !nameSearch), request.action, true);
  if (zero) {
    return denyDecision(request, "hard-denied", zero.reason ?? "Path is blocked by zeroAccessPaths.", [matchedRule(zero)], true);
  }

  if (request.command && firstMatchingExactWholeCommandAllowRule(policy.allowCommands, request.command)) {
    return undefined;
  }

  const unallowedPaths = discoveryPaths.filter((path) => !firstPathAllow(policy, path, request.action));
  const protection = firstDiscoveryPathProtection(policy, unallowedPaths, request.action, request.command !== undefined);
  if (!protection) {
    return undefined;
  }

  const targetLabel = redactSensitiveText(protection.path.projectRelativePath ?? protection.path.rawPath);
  return dangerousDecision(
    request,
    `Broad ${request.action} discovery would traverse protected path '${targetLabel}'. Narrow the search to specific files or directories, or ask the user for approval. ${protection.reason}`,
    [protection.path.nameSearch ? { ...protection.matchedRule, category: "dangerousCommands" } : protection.matchedRule],
    warnedFingerprints,
    protection.path.nameSearch ? "dangerous-command" : "path-protected",
  );
}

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
    const found = protectedRuleUnderRoot(policy, path.canonicalPath, path.searchIncludesHidden ?? true, undefined, path.reads);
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
  inCommand: boolean,
): DiscoveryPathProtection | undefined {
  for (const path of paths) {
    if (!inCommand && pathNaming(path, action, true) === "doubt") {
      const rule: MatchedRule = { category: "hardDeny", source: { kind: "builtin", label: "credential path classifier" }, pattern: path.rawPath };
      return { matchedRule: rule, reason: "The names that this search reads suggest that they hold secrets.", path };
    }
    const credential = firstCredentialLikePathDenial(policy, [path], action, true);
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

  const outsideWithoutAllow = normalizedPaths.filter((path) => isGatedOutsidePath(policy, path, request.action) && !isOnlyDoubted(request, path));
  if (outsideWithoutAllow.length === 0) {
    return undefined;
  }

  const blockedPath = outsidePathLabel(outsideWithoutAllow);
  const action = outsideWithoutAllow.map((path) => path.action ?? request.action).find((candidate) => PATH_MUTATION_ACTIONS.has(candidate)) ?? request.action;
  if (action === "read" || action === "list") {
    return denyDecision(request, "medium", `Outside-project ${action} requires an explicit allowPaths or readOnlyPaths rule.${blockedPath}`, [], false);
  }

  if (PATH_MUTATION_ACTIONS.has(action)) {
    return denyDecision(request, "dangerous", `Outside-project ${action} requires an explicit allowPaths rule and no matching protection.${blockedPath}`, [], false);
  }

  return denyDecision(request, "medium", `Outside-project shell path access requires an explicit path allow rule.${blockedPath}`, [], false);
}

function pathDoubt(
  policy: MergedGuardMePolicyConfig,
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
): string | undefined {
  if (hasUnverifiedReadPattern(request, paths, command)) return "A shell read pattern has unverified file targets.";
  if (command && paths.some(isUnprovenDirectoryChange)) return DIRECTORY_CHANGE_REASON;
  const named = paths.find((path) => !path.discovery && pathReadsContent(path, request.action, command) && pathNaming(path, request.action, command !== undefined) === "doubt");
  if (named) return `The name of '${redactSensitiveText(named.contents?.file ?? shownPath(named))}' suggests that it holds a secret.`;
  const doubted = paths.filter((path) => isGatedOutsidePath(policy, path, request.action) && isOnlyDoubted(request, path));
  const [first] = doubted;
  if (!first) return undefined;
  if (first.unresolvedRedirect) return UNRESOLVED_REDIRECT_REASON;
  return hasUnresolvedShellReference(first.rawPath)
    ? `GuardMe cannot tell which path this command uses.${outsidePathLabel(doubted)}`
    : `This call enters a folder outside the project, and GuardMe cannot check what a program changes there.${outsidePathLabel(doubted)}`;
}

function isOnlyDoubted({ command, action: requestAction }: PolicyRequest, path: NormalizedPolicyPath): boolean {
  if (command === undefined) return false;
  const action = path.action ?? requestAction;
  if (!hasUnresolvedShellReference(path.rawPath) && !path.unresolvedRedirect) return path.directoryChange === true && action === "list";
  return !PATH_MUTATION_ACTIONS.has(action) || !startsOutside(path);
}

function startsOutside({ rawPath, projectRoot }: NormalizedPolicyPath): boolean {
  const [known = ""] = /^[^$`]*/u.exec(rawPath) ?? [];
  const folder = known.slice(0, known.lastIndexOf("/") + 1);
  if (folder.startsWith("~")) return true;
  return folder !== "" && !isPathInside(projectRoot, resolve(projectRoot, folder));
}

function isGatedOutsidePath(policy: MergedGuardMePolicyConfig, path: NormalizedPolicyPath, requestAction: PolicyAction): boolean {
  if (path.isInsideProject || path.existenceCheck) {
    return false;
  }
  const action = path.action ?? requestAction;
  if ((action === "read" || action === "list") && !path.directoryChange && (path.loopValue || !hasUnresolvedShellReference(path.rawPath))) {
    return false;
  }
  return !firstPathAllow(policy, path, action);
}

function hasUnresolvedShellReference(rawPath: string): boolean {
  return rawPath.includes("$") || rawPath.includes("`") || /^~[^/]/u.test(rawPath);
}

function withCommandAccessFlags(path: NormalizedPolicyPath, command: CommandClassification | undefined): NormalizedPolicyPath {
  const accesses = command?.pathAccesses.filter((access) => access.rawPath === path.rawPath) ?? [];
  if (accesses.length === 0) {
    return path;
  }
  const directoryChange = path.directoryChange || accesses.some((access) => access.directoryChange);
  const existenceCheck = (path.existenceCheck ?? true) && accesses.every((access) => access.existenceOnly);
  return { ...path, directoryChange, existenceCheck, ...(accesses.every((access) => access.fileRedirect) ? { fileRedirect: true as const } : {}) };
}

function outsidePathLabel(paths: readonly NormalizedPolicyPath[]): string {
  const first = paths[0];
  if (!first) {
    return "";
  }
  const label = redactSensitiveText(shownPath(first));
  const action = first.action ? ` (${first.action})` : "";
  const more = paths.length > 1 ? ` (+${paths.length - 1} more)` : "";
  const unresolved = paths.some((path) => path.rawPath.includes("$"))
    ? " GuardMe cannot resolve a variable set in a loop, a branch or more than once: write the path literally, or assign it once on its own top-level line."
    : "";
  return ` Blocked path: '${label}'${action}${more}.${unresolved}`;
}

const DIRECTORY_CHANGE_REASON = "The logical directory change destination cannot be verified against the checked path.";

function directoryChangeDenial(
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
): PolicyDecision | undefined {
  if (command && paths.some((path) => isUnprovenDirectoryChange(path) && mayNameHiddenSecret(path.rawPath))) {
    return hardPathIdentityDenial(request, "directory change path", DIRECTORY_CHANGE_REASON);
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
  return toPosixPath(path.absolutePath).split("/").includes("..") &&
    (!path.exists || resolve(path.absolutePath) !== path.canonicalPath);
}

function processEnvironmentReadDenial(
  request: PolicyRequest,
  paths: readonly NormalizedPolicyPath[],
  command: CommandClassification | undefined,
): PolicyDecision | undefined {
  const readsContent = (path: NormalizedPolicyPath) => pathReadsContent(path, request.action, command);
  if (paths.some((path) => canReadProcessEnvironment(path) && readsContent(path)) || namesProcessEnvironment(request)) {
    return hardPathIdentityDenial(request, "process environment path", "Reading Linux process or thread environment files is not permitted.");
  }
  if (command && unverifiedReadPatterns(request, paths, command).some(({ rawPath }) => mayNameHiddenSecret(rawPath))) {
    return hardPathIdentityDenial(request, "unresolved read pattern", "A shell read pattern has unverified file targets. Use concrete paths instead.");
  }
  return undefined;
}

function unverifiedReadPatterns(request: PolicyRequest, paths: readonly NormalizedPolicyPath[], command: CommandClassification): readonly NormalizedPolicyPath[] {
  const patterns = paths.filter((path) => GLOB_START.test(path.rawPath.replace(/\$\{\w+\}/gu, "")) && pathReadsContent(path, request.action, command));
  return patterns.length > 0 && !areQuotedNames(patterns, command) ? patterns : [];
}

function hasUnverifiedReadPattern(request: PolicyRequest, paths: readonly NormalizedPolicyPath[], command: CommandClassification | undefined): boolean {
  return command !== undefined && unverifiedReadPatterns(request, paths, command).length > 0;
}

function namesProcessEnvironment(request: PolicyRequest): boolean {
  return unjudgedArguments(request).some((argument) => !argument.folderAllowed &&
    [argument.absolutePath, argument.canonicalPath].some((name) => name !== undefined && mayBeProcessEnvironmentPath(name)));
}

function areQuotedNames(paths: readonly NormalizedPolicyPath[], command: CommandClassification): boolean {
  const words = extractExecutableCommandSegments(command.rawCommand)
    .flatMap(({ invocation }) => [...invocation.words, ...invocation.redirects.map(({ target }) => target)]);
  return paths.every(({ rawPath }) => {
    const spelled = words.filter(({ value }) => value === rawPath);
    return spelled.length > 0 && spelled.every(({ dynamic }) => !dynamic);
  });
}

function canReadProcessEnvironment(path: NormalizedPolicyPath): boolean {
  const names = [path.rawPath, path.absolutePath, path.canonicalPath];
  return names.some((name) => isProcessEnvironmentPath(name) || (GLOB_START.test(name) && mayBeProcessEnvironmentPath(name))) || (path.recursiveSearch === true && names.some(isProcessEnvironmentSearchRoot));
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
  if (action === "read") {
    return true;
  }
  if (!command) {
    return action === "edit";
  }
  const accesses = command.pathAccesses.filter((access) => access.rawPath === path.rawPath && !access.existenceOnly);
  return accesses.some((access) => access.action === "read") ||
    (accesses.some((access) => access.action === "edit") && hasShellContentEdit(command, path.rawPath));
}

function hasShellContentEdit(command: CommandClassification, rawPath: string): boolean {
  return extractExecutableCommandSegments(command.rawCommand).some((segment) =>
    segment.matchedPatterns.includes("sed -i") &&
    segment.classification.pathAccesses.some((access) => access.rawPath === rawPath && access.action === "edit"));
}

const REMOVES_ENTRY: ReadonlySet<PolicyAction> = new Set(["delete", "move", "rename"]);

function firstCredentialLikePathDenial(
  policy: MergedGuardMePolicyConfig,
  paths: readonly NormalizedPolicyPath[],
  action: PolicyAction,
  inCommand: boolean,
): { readonly matchedRule: MatchedRule; readonly reason: string; readonly path: string } | undefined {
  for (const path of paths) {
    if (path.bulk && path.isInsideProject && REMOVES_ENTRY.has(path.action ?? action) && path.canonicalPath.split(/[\\/]/u).includes("node_modules")) continue;
    const pattern = credentialLikePathPattern(path, action, inCommand);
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
        path: path.contents?.file ?? shownPath(path),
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
      path: path.contents?.file ?? shownPath(path),
    };
  }
  return undefined;
}

function formatProtectedRuleReason(rule: MatchedRule, reason: string): string {
  const patternLabel = rule.pattern ? ` ${rule.pattern}` : "";
  return `Protected by GuardMe: ${rule.category}${patternLabel} -> ${reason} What it holds would be sent to the model, so this is blocked and no approval allows it.\nNote: Try using the tool when one is available that matches the command intent.`;
}

function zeroAccessArgumentDenial(policy: MergedGuardMePolicyConfig, request: PolicyRequest): PolicyDecision | undefined {
  const searched = request.targets.filter((target): target is ShellArgument => target.kind === "path" && target.recursiveSearch === true);
  for (const argument of differentPlaces(request.shellArguments ?? searched)) {
    const path = { ...normalizedPathFromTarget(argument, request.cwd), inputPath: "" };
    const paths = argument.recursiveSearch ? [path, anyChildOfPolicyPath(path)] : [path];
    const named = policy.zeroAccessPaths.find((rule) => paths.some((candidate) => namesRulePath(rule.pattern, candidate)));
    if (named) {
      const file = GLOB_START.test(argument.raw) ? argument.absolutePath : argument.raw;
      return denyDecision(request, "hard-denied", (named.reason ?? "Path is blocked by zeroAccessPaths.") + reachedFile(request, file), [matchedRule(named)], true);
    }
    const folderAllowed = argument.folderAllowed || (argument.recursiveSearch ? path.isInsideProject : argument.folderNamed);
    const held = folderAllowed ? undefined : policy.zeroAccessPaths.find((rule) => holdsRulePath(rule.pattern, path, argument.reads));
    if (held) {
      return denyDecision(request, "hard-denied", `'${redactSensitiveText(argument.raw)}' holds '${held.pattern}', which zeroAccessPaths protects. Name only the files or folders you need, or list the folder without passing its names to another command.`, [matchedRule(held)], true);
    }
  }
  return undefined;
}

function firstHardPathDenial(
  policy: MergedGuardMePolicyConfig,
  paths: readonly NormalizedPolicyPath[],
  action: PolicyAction,
): { readonly rule: SourcedGuardMePathRule; readonly reason: string; readonly path: string } | undefined {
  for (const path of paths) {
    const pathAction = path.action ?? action;
    const zero = firstMatchingPathRule(policy.zeroAccessPaths, [path], action, true);
    if (zero) {
      return { rule: zero, reason: zero.reason ?? "Path is blocked by zeroAccessPaths.", path: shownPath(path) };
    }

    const credential = firstMatchingPathRule(policy.protectedCredentialPaths, [path], action, true);
    if (credential) {
      return { rule: credential, reason: credential.reason ?? "Credential-like path is protected.", path: shownPath(path) };
    }

    if (PATH_MUTATION_ACTIONS.has(pathAction)) {
      const readOnly = firstMatchingPathRule(policy.readOnlyPaths, [path], action, true);
      if (readOnly) {
        return { rule: readOnly, reason: readOnly.reason ?? "Path is read-only and cannot be mutated.", path: shownPath(path) };
      }
    }

    if (DELETE_LIKE_ACTIONS.has(pathAction)) {
      const noDelete = firstMatchingPathRule(policy.noDeletePaths, [path], action, true);
      if (noDelete) {
        return { rule: noDelete, reason: noDelete.reason ?? "Path cannot be deleted, moved, or renamed.", path: shownPath(path) };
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
    policyMissingRecommendation: parent.policyMissingRecommendation ?? `Request user approval or add an exact allowCommands rule for '${segmentLabel(segment)}'.`,
  };
}

const MAX_SEGMENT_LABEL = 300;

function segmentLabel({ normalizedText }: ExecutableCommandSegment): string {
  const text = redactSensitiveText(normalizedText);
  return text.length <= MAX_SEGMENT_LABEL ? text : `${text.slice(0, MAX_SEGMENT_LABEL)}…`;
}

function commandSegmentDangerousReason(
  segment: ExecutableCommandSegment,
  dangerousRule: SourcedGuardMeRule | undefined,
  aggregateCommand: CommandClassification | undefined,
  failureIndex: number,
): string {
  const baseReason = dangerousRule?.reason ?? segment.reason ?? aggregateCommand?.reason ?? "Dangerous command segment requires coaching or user approval.";
  const prefix = failureIndex === 0 ? "" : "Another ";
  return `${prefix}Shell segment '${segmentLabel(segment)}' requires an exact allowCommands rule or user approval. ${baseReason}`;
}

function commandSegmentPolicyMissingReason(segment: ExecutableCommandSegment, allowedSegments: readonly string[]): string {
  return `No allowCommands rule matches shell segment '${segmentLabel(segment)}'. GuardMe blocks unclassified shell command segments by default.${allowedSegmentsSummary(allowedSegments)}`;
}

function allowedSegmentsSummary(allowedSegments: readonly string[]): string {
  if (allowedSegments.length === 0) {
    return "";
  }
  const suffix = allowedSegments.length === 1 ? "" : "s";
  return ` Previously allowed segment${suffix}: ${allowedSegments.join(", ")}.`;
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
  const labels = additional.slice(0, MAX_LISTED_ADDITIONAL_FAILURES).map((failure) => segmentLabel(failure.segment));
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
    recommendation: "Confirm this call only, or reach the goal with a command GuardMe can inspect.",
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
  const generalise = options.reasonCode === "policy-missing-command" && options.risk === "medium" && !options.request.requiresExactCommandAllow;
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

const SUBCOMMAND_TOOLS = new Set([
  "git", "gh", "npm", "pnpm", "yarn", "npx", "docker", "kubectl", "cargo", "go", "pip", "apt", "apt-get", "brew", "systemctl", "terraform", "make",
]);
const EXACT_ONLY_COMMANDS = new Set([
  "sudo", "env", "xargs", "sh", "bash", "zsh", "eval", "exec", "nohup", "time", "ssh", "python", "python3", "node", "perl", "ruby",
]);
const PLAIN_COMMAND_WORD = /^[\w.@+/-]+$/u;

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

function credentialLikePathPattern(path: NormalizedPolicyPath, action: PolicyAction, inCommand: boolean): string | undefined {
  if (path.fresh) return undefined;
  for (const candidate of credentialPathCandidates(path)) {
    const pattern = credentialCandidatePattern(candidate);
    if (pattern) {
      return pattern;
    }
  }
  return pathNaming(path, action, inCommand) === "secret" ? "credential-like filename" : undefined;
}

function pathNaming(path: NormalizedPolicyPath, action: PolicyAction, inCommand: boolean): SecretNaming | undefined {
  if (path.bulk || path.byVariable || path.fresh || path.directoryChange || path.existenceCheck) return undefined;
  if (path.contents !== undefined) return (path.action ?? action) === "list" ? undefined : path.contents.naming;
  if (!path.exists && GLOB_START.test(path.rawPath)) return pathNaming({ ...path, exists: true }, action, inCommand) === undefined ? undefined : "doubt";
  const names = credentialPathCandidates(path).map((candidate) => secretNaming(candidate.split("/").pop() ?? candidate, path.discovery));
  const namings = [...names, inCommand ? secretNaming(namedPart(path.rawPath, path), path.discovery) : undefined];
  return namings.includes("secret") ? "secret" : namings.find((naming) => naming !== undefined);
}


const CREDENTIAL_BASENAME_PREFIXES = [".npmrc", ".pypirc", ".netrc"] as const;

function credentialCandidatePattern(candidate: string): string | undefined {
  const basename = candidate.split("/").pop() ?? candidate;
  return envCredentialPattern(candidate, basename)
    ?? basenameCredentialPattern(basename)
    ?? credentialFolder(candidate)
    ?? cloudConfigCredentialPattern(candidate);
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

function cloudConfigCredentialPattern(candidate: string): string | undefined {
  if (candidate.includes("/.config/gcloud") || candidate.startsWith(".config/gcloud")) {
    return ".config/gcloud";
  }
  return candidate.endsWith("/.docker/config.json") || candidate === ".docker/config.json" ? ".docker/config.json" : undefined;
}

function credentialPathCandidates(path: NormalizedPolicyPath): readonly string[] {
  return [path.rawPath, path.inputPath, path.projectRelativePath, path.absolutePath, path.canonicalPath]
    .filter((candidate): candidate is string => typeof candidate === "string" && candidate.trim() !== "")
    .map((candidate) => toPosixPath(candidate).toLowerCase());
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

function targetReadFlags(target: PathTarget) {
  return {
    ...(target.discovery ? { discovery: true as const } : {}),
    ...(target.existenceCheck ? { existenceCheck: true as const } : {}),
    ...(target.directoryChange ? { directoryChange: true as const } : {}),
    ...(target.recursiveSearch ? { recursiveSearch: true as const, searchIncludesHidden: target.searchIncludesHidden ?? true } : {}),
  };
}

const CLASSIFIER_LABEL = "command classifier";

function hardDenyMatchedRule(command: CommandClassification, category: MatchedRule["category"] = "hardDeny"): MatchedRule {
  return {
    category,
    source: { kind: "builtin", label: CLASSIFIER_LABEL },
    pattern: command.matchedPatterns.join(" ") || command.commandName,
    actions: command.actions,
    reason: command.reason,
  };
}

function normalizedPathFromTarget(target: PathTarget, cwd: string): NormalizedPolicyPath {
  const projectRoot = target.projectRoot ?? resolve(cwd);
  const inputPath = target.fresh === undefined ? stripPiPathPrefix(target.raw) : "";
  const absolutePath = target.absolutePath ?? target.canonicalPath ?? resolve(projectRoot, inputPath);
  const canonicalPath = target.canonicalPath ?? absolutePath;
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
    ...targetReadFlags(target),
    ...(target.action ? { action: target.action } : {}),
    ...(target.fromEnteredFolder ? { fromEnteredFolder: true as const } : {}),
    ...(target.linkDoubt ? { linkDoubt: target.linkDoubt } : {}),
    ...(target.loopValue ? { loopValue: true as const } : {}),
    ...(target.bulk ? { bulk: true as const } : {}),
    ...(target.byVariable ? { byVariable: true as const } : {}),
    ...(target.fresh ? { fresh: target.fresh } : {}),
    ...(target.contents ? { contents: target.contents } : {}),
    ...(target.nameSearch ? { nameSearch: true as const } : {}),
    ...(target.reads ? { reads: target.reads } : {}),
  };
}

