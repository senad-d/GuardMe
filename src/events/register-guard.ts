import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import type { Dirent } from "node:fs";
import { glob, readFile, readdir, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, join, resolve as resolvePath } from "node:path";

import { BUILT_IN_GUARDED_TOOLS, EXTENSION_STATUS_KEY, type GuardedToolContract } from "../constants.ts";
import type { PathTarget, PolicyAction, PolicyDecision, PolicyDiagnostic, PolicyRequest, PolicyTarget, UserDecision } from "../policy/action.ts";
import {
  UNRESOLVED_REDIRECT_REASON,
  classifyShellCommand,
  detectLocalScriptExecutions,
  detectPackageScriptExecutions,
  extractExecutableCommandSegments,
  resolveInitialShellProgram,
  runsCodeFromInput,
  selectRuntimeFileInvocation,
  type ExecutableCommandSegment,
  type LocalScriptExecution,
  type PackageScriptExecution,
} from "../policy/commands.ts";
import { ASK_BY_RETRY, createPolicyFingerprint, evaluatePolicyRequest, isAgentAutomaticApprovalEligible, scriptFindingDecision, type EvaluatePolicyRequestOptions } from "../policy/evaluate.ts";
import {
  analyzeInterpreterScript,
  detectInterpreterScriptExecutions,
  interpreterScriptLanguage,
  type InterpreterScriptAnalysis,
  type InterpreterScriptExecution,
} from "../policy/interpreter-scripts.ts";
import { agreesWithPiPath, expandStableShellVariables, isPathInside, isProcessEnvironmentSearchRoot, normalizePolicyPath, pathTargetFromNormalizedPath, resolveScriptDirnameZero } from "../policy/paths.ts";
import { nativeExecutableTokens, runtimeFileOperands, sessionScratchRoots, trackedRemovalTargets } from "../policy/shell-target-facts.ts";
import { analyzeScriptShellFacts, substituteResolvedVariables, type ScriptShellFacts } from "../policy/script-variables.ts";
import { expandAssignedPathVariables } from "../policy/temp-variables.ts";
import { isHiddenBelow, recursiveSearchRoots, type RecursiveSearchRoot } from "../policy/recursive-search.ts";
import { containsCredentialKeyword, isProtectedEnvFileSegment } from "../policy/sensitive-paths.ts";
import { redactSensitiveText } from "../policy/redact.ts";
import {
  extractScriptCommandsFromContent,
  isShellScript,
  type ExtractedScriptCommand,
  type ScriptContentExtractionResult,
} from "../policy/script-content.ts";
import { loadGuardMeConfig, policyFilesSignature } from "../config/load-config.ts";
import { type ApprovalRule, approvalRule, commandApprovalPersistenceRefusal, persistUserDecisionRule } from "../config/write-policy.ts";
import { type PersistedDecisionTarget, appendAutomaticDecisionRecord, appendDecisionRecord, appendWarningRecord } from "../state/warnings.ts";
import {
  APPROVAL_UNAVAILABLE_NEXT_STEP,
  formatAgentModeBlockReason,
  formatApprovalUnavailableBlockReason,
  approvalChoices,
  isAllowDecision,
  requestApprovalDecision,
  type ApprovalUiContext,
} from "../ui/approval-modal.ts";
import {
  agentApprovalEligibility,
  beginGuardMeAgentTurn,
  consumeAgentApproval,
  deferAgentApproval,
  formatGuardMeStatus,
  getGuardMeSessionState,
  getLastKnownGuardedTools,
  hasSessionAgentAllow,
  recordAgentApprovalBlock,
  recordSessionAgentAllow,
  recordGuardMeGuidance,
  setGuardMeSessionState,
  type GuardMeSessionState,
} from "./session-store.ts";

export interface GuardedToolCallEvent {
  readonly toolName: string;
  readonly input: unknown;
}

export interface GuardedToolCallContext {
  readonly cwd: string;
  readonly hasUI: boolean;
  readonly mode?: string;
  readonly ui?: {
    readonly setStatus?: (key: string, text: string | undefined) => void;
  };
}

export interface ToolCallBlockResult {
  readonly block: true;
  readonly reason: string;
}

interface ClassifiedShellRequest {
  readonly request: PolicyRequest;
  readonly commandClassification: ReturnType<typeof classifyShellCommand>;
}

type ScriptInspectionSourceKind = "script-content" | "local-script";
type PersistedPolicyTarget = PersistedDecisionTarget;
type StateFileSourceKind = "global" | "local";

const AGENT_APPROVAL_NEXT_STEP =
  "If this exact action is still necessary, retry it once in a later agent turn. Duplicate calls in the current assistant response remain blocked. An approved policy-missing command stays allowed for this session; dangerous actions are approved once per retry cycle.";
const AGENT_SESSION_ALLOW_AUDIT_REASON =
  "GuardMe agent mode allowed this policy-missing command again under the session allowance granted by its earlier automatic approval.";
const AGENT_APPROVAL_BLOCK_REASON =
  "GuardMe approvalMode 'agent' blocks the first attempt in this process and duplicate attempts from the same agent turn. An identical fingerprint may receive one automatic allow-once only in a later agent turn.";
const AGENT_FINAL_REASON =
  "GuardMe approvalMode 'agent': this refusal is final. No retry, rephrasing or approval lifts it, and nobody can approve it from here.";

// Agent mode has no approval dialog and no user to ask, so the guidance names
// the way that does pass instead of "ask the user" or "propose a rule".
function agentModeAlternative(decision: PolicyDecision): string {
  const reason = decision.reason;
  if (/environment variables/i.test(reason)) {
    return "Environment values are never shown to agents; use the values your instructions give.";
  }
  if (/outside-project/i.test(reason)) {
    return "Keep files in the project, or put scratch under the run's TMPDIR (as $TMPDIR or its literal path).";
  }
  if (/heredoc|inline code|ambiguous destructive|generic shell command/i.test(reason)) {
    return "Write the code to a script file in the project or under $TMPDIR with the write tool, then run that file; GuardMe inspects script files before they run.";
  }
  if (/no allowcommands rule/i.test(reason)) {
    return "Use a guarded built-in tool (read, edit, write) or a command that is allowed.";
  }
  return "Reach the goal another way: a guarded built-in tool (read, edit, write) or a narrower command inside the project.";
}

interface ScriptInspectionSource {
  readonly sourceKind: ScriptInspectionSourceKind;
  readonly sourcePath: string | undefined;
  readonly snippetLabel: string;
  /** False for commands spawned by interpreter scripts: they follow the same rules as typed commands. */
  readonly exactCommandAllow?: boolean;
  /** The script was judged as one command: walk its lines only for the scripts they run. */
  readonly nestedScriptsOnly?: boolean;
  /** Absolute directory of the shell script being inspected; resolves `$(dirname "$0")`. */
  readonly scriptDirectory?: string;
  /** Resolved assignments and top-level lines of the shell script being inspected. */
  readonly shellFacts?: ScriptShellFacts;
}

interface ScriptContentInspectionOptions extends ScriptInspectionSource {
  readonly shellHint?: boolean;
  readonly allowCommandDefaultDeny?: boolean;
  /** Scripts already inspected in this chain; set when scripts it runs must be inspected too. */
  readonly visitedScripts?: Set<string>;
  /** Package manifests and named scripts currently on the Node lookup chain. */
  readonly visitedPackageScripts?: Set<string>;
  /** Segments the user already allowed in this tool call (shell directory + command); asked once per call. */
  readonly approvedSegments?: Set<string>;
}

// Pi's inter-extension bus. Herdr's Pi integration reports the agent as
// blocked while a "herdr:blocked" request is active, so an orchestrator sees a
// pending approval instead of a tool call that is still running.
let approvalEvents: Pick<ExtensionAPI["events"], "emit"> | undefined;
// Pairs the open and close event of one approval prompt.
let approvalEventId = 0;
const MAX_EVENT_COMMAND_LENGTH = 4000;

/** Register GuardMe tool-call enforcement handlers. */
export function registerGuard(pi: ExtensionAPI): void {
  approvalEvents = pi.events;
  pi.on("turn_start", handleGuardMeTurnStart);
  pi.on("tool_call", async (event, ctx) => evaluateGuardedToolCall(event, ctx));
}

function handleGuardMeTurnStart(): void {
  beginGuardMeAgentTurn();
}

export async function evaluateGuardedToolCall(
  event: GuardedToolCallEvent,
  ctx: GuardedToolCallContext,
): Promise<ToolCallBlockResult | undefined> {
  const loadedState = getGuardMeSessionState();
  const guardedTools: Readonly<Record<string, GuardedToolContract>> =
    loadedState?.config.config.guardedTools ?? getLastKnownGuardedTools() ?? BUILT_IN_GUARDED_TOOLS;
  const contract = Object.hasOwn(guardedTools, event.toolName)
    ? guardedTools[event.toolName]
    : undefined;
  if (!contract) {
    return undefined;
  }
  if (!loadedState) {
    return block("GuardMe blocked the tool call because policy state is not initialized.");
  }
  if (!loadedState.enabled) {
    return undefined;
  }
  const state = await reloadPolicyIfChanged(loadedState);

  const mapped = await mapToolCallToPolicyRequest(event, ctx.cwd, state.homeDir, contract);
  if ("error" in mapped) {
    return block(mapped.error);
  }

  const decision = evaluatePolicyRequest({
    policy: state.config.config,
    request: mapped.request,
    commandClassification: mapped.commandClassification,
    warnedFingerprints: state.warnings.warnedFingerprints,
  });

  if (contract === "bash" && decision.outcome !== "deny") {
    const scriptBlock = await inspectLocalScriptsBeforeExecution(state, ctx, mapped.request);
    if (scriptBlock) {
      return scriptBlock;
    }
  }

  if (event.toolName === "bash" && mapped.commandClassification?.uncheckedRuntimeOperands && isInspectionReview(decision)) {
    return handleRuntimeFileReview(state, ctx, event, { ...mapped, commandClassification: mapped.commandClassification }, decision);
  }
  const directBlock = await handleEvaluatedDecision(state, ctx, mapped, decision);
  if (directBlock) {
    return directBlock;
  }

  if (isEditMutationContract(contract) && !state.insecureEdits) {
    return inspectWriteEditContentBeforeMutation(state, ctx, event, mapped.request, contract);
  }

  return undefined;
}

export async function mapToolCallToPolicyRequest(
  event: GuardedToolCallEvent,
  cwd: string,
  homeDir?: string,
  contract: GuardedToolContract = BUILT_IN_GUARDED_TOOLS[event.toolName as GuardedToolContract] ?? "read",
  shellDirectory?: string,
): Promise<
  | { readonly request: PolicyRequest; readonly commandClassification?: ReturnType<typeof classifyShellCommand> }
  | { readonly error: string }
> {
  if (contract === "bash") {
    return mapShellToolCallToPolicyRequest(event, cwd, homeDir, shellDirectory);
  }

  const action = toolContractToAction(contract);
  const isBuiltin = Object.hasOwn(BUILT_IN_GUARDED_TOOLS, event.toolName);
  const pathValues = extractToolPathValues(contract, event.input, !isBuiltin);
  if (pathValues.length === 0) {
    return { error: `GuardMe could not evaluate ${event.toolName} because no path input was found.` };
  }

  const normalized = await normalizeTargets(pathValues, cwd, homeDir, false, undefined, isBuiltin ? event.toolName : undefined);
  if ("error" in normalized) {
    return { error: normalized.error };
  }
  const discoveryTargets = protectedDiscoveryTargets(contract, event.input);
  // The grep tool searches content recursively, including dot-files, so an
  // outside root gets the same protected-descendant gate as `grep -r`.
  const searchRoots = contract === "grep" ? normalized.targets.map((target) => ({ raw: target.raw, includesHidden: true })) : [];
  const searchTargets = await outsideSearchTargets(normalized.targets, searchRoots);
  return {
    request: {
      toolName: event.toolName,
      action,
      cwd,
      targets: [...searchTargets.targets, ...discoveryTargets, ...searchTargets.descendants],
    },
  };
}

async function mapShellToolCallToPolicyRequest(
  event: GuardedToolCallEvent,
  cwd: string,
  homeDir: string | undefined,
  shellDirectory: string | undefined,
  originalCommand?: string,
): Promise<ClassifiedShellRequest | { readonly error: string }> {
  const rawCommand = readStringProperty(event.input, "command");
  if (!rawCommand) {
    return { error: `GuardMe could not evaluate ${event.toolName} as bash because input.command is missing.` };
  }
  // The shell expands these from the agent's own environment; the literal
  // path is what gets checked, so scratch under $TMPDIR passes like its path.
  // Names assigned from mktemp resolve to their template path for the same reason.
  const outerCommand = event.toolName === "bash" && originalCommand === undefined && shellDirectory === undefined;
  const literalProgram = outerCommand && !process.env.BASH_ENV && !process.env.ENV
    ? resolveInitialShellProgram(rawCommand, (name, loopVariable) => resolveOuterShellScalar(name, loopVariable, cwd))
    : undefined;
  const command = expandAssignedPathVariables(expandStableShellVariables(literalProgram ?? rawCommand, process.env, cwd), process.env, cwd);
  const original = originalCommand ?? rawCommand;
  // Waive review only for the operand resolved above, not for other input in the call.
  const commandClassification = classifyShellWithProvenance(command, literalProgram ?? original, original);
  const provenance = shellProvenance(commandClassification, command, original);
  const targets = await shellCommandTargets(commandClassification, cwd, homeDir, shellDirectory);
  if ("error" in targets) {
    // Keep an unproven shell operand denied without inventing a checked target.
    return {
      request: { toolName: event.toolName, action: commandClassification.primaryAction, cwd, command, ...provenance, targets: [], riskHint: "hard-denied" },
      commandClassification: unresolvedShellPath(commandClassification, targets.error),
    };
  }
  const trackedPaths = await trackedRemovalTargets(commandClassification, cwd);
  // Use the same stable-path resolver for the executable and its scratch root.
  const tmpDir = expandStableShellVariables("$TMPDIR", process.env, cwd);
  const [nativeExecutables, scratchRoots] = await Promise.all([nativeExecutableTokens(command, cwd, tmpDir), sessionScratchRoots(tmpDir)]);
  return {
    request: {
      toolName: event.toolName,
      action: commandClassification.primaryAction,
      cwd,
      command,
      ...provenance,
      targets: targets.targets,
      riskHint: commandClassification.risk,
      ...(trackedPaths.length > 0 ? { trackedPaths } : {}),
      ...(nativeExecutables.length > 0 ? { nativeExecutables } : {}),
      ...(scratchRoots.length > 0 ? { scratchRoots } : {}),
      ...(shellDirectory ? { shellDirectory } : {}),
    },
    commandClassification,
  };
}

function unresolvedShellPath(classified: ReturnType<typeof classifyShellCommand>, reason: string): ReturnType<typeof classifyShellCommand> {
  if (classified.inspectionError === "limit") return classified;
  return { ...classified, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, requiresUserDecision: false, reason, matchedPatterns: ["unresolved-shell-path"] };
}

function resolveOuterShellScalar(name: string, loopVariable: boolean, cwd: string): string | undefined {
  const reference = `$${name}`;
  const stable = expandStableShellVariables(reference, process.env, cwd);
  if (stable !== reference) return stable;
  // Before any preceding Bash command, an unexported loop variable in the inner program
  // has no value in the outer shell. An inherited variable is not assumed safe.
  return loopVariable && !Object.hasOwn(process.env, name) ? "" : undefined;
}

function classifyShellWithProvenance(command: string, original: string, submittedCommand = original): ReturnType<typeof classifyShellCommand> {
  const classified = classifyShellCommand(command);
  if (classified.inspectionError === "limit") return classified;
  const originalClassification = command === original ? classified : classifyShellCommand(original);
  const submitted = submittedCommand === original ? originalClassification : classifyShellCommand(submittedCommand);
  const exhausted = [originalClassification, submitted].find(({ inspectionError }) => inspectionError === "limit");
  if (exhausted) {
    return { ...classified, inspectionError: "limit", kind: "hard-denied", risk: "hard-denied", hardDenied: true,
      dangerous: true, requiresUserDecision: false, reason: exhausted.reason, review: undefined };
  }
  if (command === original || classified.hardDenied) return classified;
  if (originalClassification.inspectionError === "syntax") return { ...originalClassification, rawCommand: command };
  return originalClassification.review ? { ...classified, review: originalClassification.review } : classified;
}

function shellProvenance(classified: ReturnType<typeof classifyShellCommand>, command: string, original: string): Pick<PolicyRequest, "originalCommand" | "reviewMode"> {
  return {
    ...(original === command ? {} : { originalCommand: original }),
    ...(classified.review ? { reviewMode: classified.review.mode } : {}),
  };
}

type EvaluatedCall = { readonly request: PolicyRequest; readonly commandClassification?: ReturnType<typeof classifyShellCommand> };
interface ScriptApprovalCache {
  readonly entries: Set<string> | undefined;
  readonly wholeScript?: { readonly path: string; readonly invocation: string };
}

function ordinaryDecisionAfterReview(state: GuardMeSessionState, mapped: EvaluatedCall, packageDefaultsAfterInputReview = false): PolicyDecision {
  const { reviewMode: _mode, ...request } = mapped.request;
  const { review: _review, ...classification } = mapped.commandClassification ?? classifyShellCommand(request.command ?? "");
  const options = {
    policy: state.config.config,
    request,
    commandClassification: classification,
    warnedFingerprints: currentWarnedFingerprints(state),
    packageDefaultsAfterInputReview,
  };
  // The user is already at the dialog. A separate approval still needs its own
  // answer, but shouldn't spend this call's input consent on another coaching turn.
  return promptWithoutCoaching(options, evaluatePolicyRequest(options));
}

function promptWithoutCoaching(options: EvaluatePolicyRequestOptions, decision: PolicyDecision): PolicyDecision {
  if (decision.outcome !== "coach") return decision;
  const retried = evaluatePolicyRequest({ ...options, warnedFingerprints: new Set([...(options.warnedFingerprints ?? []), decision.fingerprint]) });
  return retried.outcome === "needs-user-decision" ? retried : decision;
}

async function handleEvaluatedDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  mapped: EvaluatedCall,
  decision: PolicyDecision,
  approvals?: ScriptApprovalCache,
): Promise<ToolCallBlockResult | undefined> {
  const blocked = await handleScriptCommandDecision(state, ctx, mapped.request, decision, approvals);
  if (blocked || !isInspectionReview(decision)) return blocked;
  return handleScriptCommandDecision(state, ctx, mapped.request, ordinaryDecisionAfterReview(state, mapped), approvals);
}

async function handleRuntimeFileReview(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  event: GuardedToolCallEvent,
  mapped: ClassifiedShellRequest,
  decision: PolicyDecision,
): Promise<ToolCallBlockResult | undefined> {
  const refused = await handlePolicyDecision(state, ctx, mapped.request, decision);
  if (refused) return refused;

  const input = event.input;
  const submitted = mapped.request.command;
  const bound = isRecord(input) && input.command === submitted ? await bindRuntimeFileCall(mapped, state.homeDir) : undefined;
  if (!bound || !isRecord(input)) {
    return handlePolicyDecision(state, ctx, mapped.request, ordinaryDecisionAfterReview(state, mapped));
  }

  // Keep the submitted carrier and its independent rules. Only the now-bound
  // child can clear the runtime-operand gate, and the concrete argv is checked too.
  const { uncheckedRuntimeOperands: _checked, ...classification } = mapped.commandClassification;
  const original = ordinaryDecisionAfterReview(state, { ...mapped, commandClassification: classification });
  const concrete = ordinaryDecisionAfterReview(state, bound);
  const checks = [[bound.request, concrete], [mapped.request, original]] as const;
  const denial = checks.find(([, check]) => check.outcome === "deny");
  if (denial) return handlePolicyDecision(state, ctx, ...denial);
  for (const [request, check] of checks) {
    const blocked = await handlePolicyDecision(state, ctx, request, check);
    if (blocked) return blocked;
  }

  // Do not re-enumerate the producer. Recheck the approved paths in case the
  // separate ordinary policy prompt gave them time to resolve differently.
  const rewritten = bound.request.command;
  const refreshed = await mapShellToolCallToPolicyRequest({ toolName: "bash", input: { command: rewritten } }, mapped.request.cwd, state.homeDir, undefined);
  if ("error" in refreshed || !agreesWithBoundRuntimeCall(state, bound, concrete, refreshed) ||
    input.command !== submitted || ctx.cwd !== mapped.request.cwd) {
    return block("GuardMe could not confirm the checked child operands still match this tool call. Retry with literal paths.");
  }
  input.command = rewritten;
  return undefined;
}

function agreesWithBoundRuntimeCall(state: GuardMeSessionState, bound: ClassifiedShellRequest, approved: PolicyDecision, refreshed: ClassifiedShellRequest): boolean {
  if (createPolicyFingerprint(refreshed.request) !== createPolicyFingerprint(bound.request)) return false;
  if (refreshed.commandClassification.hardDenied || refreshed.commandClassification.review) return false;
  const fresh = ordinaryDecisionAfterReview(state, refreshed);
  return fresh.outcome === "allow" || (fresh.outcome === "needs-user-decision" && approved.outcome === "needs-user-decision" &&
    fresh.fingerprint === approved.fingerprint);
}

async function bindRuntimeFileCall(mapped: ClassifiedShellRequest, homeDir: string | undefined): Promise<ClassifiedShellRequest | undefined> {
  const { command, originalCommand, cwd, targets } = mapped.request;
  if (!command || originalCommand || process.env.BASH_ENV || process.env.ENV) return undefined;
  const selection = selectRuntimeFileInvocation(command);
  if (!selection) return undefined;
  const { source, child, action, piped, perFile } = selection;
  if (source.kind === "find" && !targets.some((target) => target.kind === "path" && target.action === "list" &&
    target.raw === source.root && target.isInsideProject)) return undefined;
  const operands = await runtimeFileOperands(source, cwd);
  if (!operands || (piped && operands.length === 0)) return undefined;
  const calls = perFile ? operands.map((path) => [...child, path].join(" ")) : [[...child, ...operands].join(" ")];
  const rewritten = operands.length === 0 ? "true" : calls.join(" ; ");
  const bound = await mapShellToolCallToPolicyRequest({ toolName: "bash", input: { command: rewritten } }, cwd, homeDir, undefined);
  if ("error" in bound || bound.request.command !== rewritten || bound.commandClassification.review) return undefined;
  const checked = new Set(bound.request.targets.flatMap((target) => target.kind === "path" && target.action === action && target.canonicalPath ? [target.raw] : []));
  return operands.every((path) => checked.has(path)) ? bound : undefined;
}

function isInspectionReview(decision: PolicyDecision): boolean {
  return decision.reasonCode === "inspection-review";
}

async function handlePolicyDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  decision: PolicyDecision,
): Promise<ToolCallBlockResult | undefined> {
  await persistCoachingWarningIfNeeded(state, request, decision);
  if (decision.outcome === "coach" || decision.outcome === "deny") {
    refreshGuardMeStatus(ctx);
  }
  if (decision.outcome === "coach" && usesAgentApprovalMode(state)) {
    recordAgentApprovalBlock(decision.fingerprint);
    const alternative = agentModeAlternative(decision);
    recordDecisionGuidance(request, decision, `${alternative} ${AGENT_APPROVAL_NEXT_STEP}`);
    return block(formatAgentModeBlockReason(request, decision, `GuardMe coaching: ${alternative}`, AGENT_APPROVAL_NEXT_STEP));
  }
  if (decision.outcome === "needs-user-decision") {
    return handleApprovalDecision(state, ctx, request, decision);
  }
  if (decision.outcome === "deny" && usesAgentApprovalMode(state)) {
    const alternative = agentModeAlternative(decision);
    recordDecisionGuidance(request, decision, alternative);
    return block(`${decision.reason}\n\n${AGENT_FINAL_REASON}\nNext step: ${alternative}`);
  }
  return policyDecisionToToolBlock(request, decision);
}

async function handleApprovalDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  decision: Extract<PolicyDecision, { readonly outcome: "needs-user-decision" }>,
): Promise<ToolCallBlockResult | undefined> {
  const agentApproval = await resolveAgentModeApproval(state, decision);
  if (agentApproval === "allowed") {
    refreshGuardMeStatus(ctx);
    return undefined;
  }
  if (agentApproval === "blocked" && !isAgentAutomaticApprovalEligible(decision)) {
    const alternative = agentModeAlternative(decision);
    recordDecisionGuidance(request, decision, alternative);
    return block(formatAgentModeBlockReason(request, decision, AGENT_FINAL_REASON, alternative));
  }
  if (agentApproval === "blocked") {
    recordDecisionGuidance(request, decision, AGENT_APPROVAL_NEXT_STEP);
    return block(formatAgentModeBlockReason(request, decision, AGENT_APPROVAL_BLOCK_REASON, AGENT_APPROVAL_NEXT_STEP));
  }

  const review = isInspectionReview(decision);
  const rule: ApprovalRule = review
    ? { pattern: "", covers: "uninspected program input for this call only", exact: true, scopes: ["once"] }
    : approvalRule(request, decision, state.projectTrusted);
  const id = ++approvalEventId;
  approvalEvents?.emit("herdr:blocked", { active: true, id, label: `GuardMe approval: ${request.toolName}`, guard: approvalEventGuard(request, decision, rule) });
  let approval: Awaited<ReturnType<typeof requestApprovalDecision>>;
  try {
    approval = await requestApprovalDecision(toApprovalContext(ctx, state.config.config.approvalMode, rule), request, decision);
  } finally {
    approvalEvents?.emit("herdr:blocked", { active: false, id });
  }
  if (approval.kind === "blocked") {
    recordDecisionGuidance(request, decision, APPROVAL_UNAVAILABLE_NEXT_STEP);
    return block(formatApprovalUnavailableBlockReason(request, decision, approval.reason));
  }
  if (review && approval.decision !== "allow-once") {
    return block("GuardMe did not receive one-call consent for the uninspected program.");
  }
  const persisted = await persistApprovalRuleIfRequested(state, request, approval.decision, decision);
  if (!persisted.saved) {
    recordDecisionGuidance(request, decision, persisted.reason);
    return block(persisted.reason);
  }
  await reloadPolicyAfterPersistentDecision(state, persisted.persistedTo);
  await appendApprovalDecisionRecord(state, approval.decision, persisted.persistedTo, decision.fingerprint, {
    toolName: request.toolName,
    target: describePolicyRequestTarget(request),
    ...(persisted.persistedTo === "none" ? {} : { rule: rule.pattern }),
  });
  refreshGuardMeStatus(ctx);
  if (isAllowDecision(approval.decision)) {
    return undefined;
  }
  const reason = `GuardMe denied this action by user decision: ${approval.decision}.`;
  recordDecisionGuidance(request, decision, reason);
  return block(reason);
}

/** Card data for orchestrators: what is asked, why, and what a saved choice writes. */
function approvalEventGuard(request: PolicyRequest, decision: PolicyDecision, rule: ApprovalRule): Record<string, unknown> {
  const paths = request.targets.map((target) => target.raw).filter(Boolean).join(", ");
  return {
    name: "guardme",
    kind: request.command ? "command" : "path",
    title: request.command ? "Command needs approval" : "File access needs approval",
    risk: decision.risk,
    tool: request.toolName,
    ...(request.command ? { command: redactSensitiveText(request.command).slice(0, MAX_EVENT_COMMAND_LENGTH) } : {}),
    subject: redactSensitiveText(decision.commandSegment ?? request.command ?? paths),
    reason: redactSensitiveText(decision.reason),
    rule,
    options: approvalChoices(decision.risk, rule.scopes).map((choice) => choice.label),
  };
}

type AgentModeApprovalResolution = "not-applicable" | "blocked" | "allowed";

async function resolveAgentModeApproval(
  state: GuardMeSessionState,
  decision: Extract<PolicyDecision, { readonly outcome: "needs-user-decision" }>,
): Promise<AgentModeApprovalResolution> {
  if (!usesAgentApprovalMode(state)) {
    return "not-applicable";
  }
  if (!isAgentAutomaticApprovalEligible(decision)) {
    return "blocked";
  }

  const fingerprint = decision.fingerprint;
  if (hasSessionAgentAllow(fingerprint)) {
    if (!(await appendAutomaticApprovalDecisionRecord(state, fingerprint, AGENT_SESSION_ALLOW_AUDIT_REASON))) {
      return "blocked";
    }
    return "allowed";
  }
  if (agentApprovalEligibility(fingerprint) !== "later-turn") {
    recordAgentApprovalBlock(fingerprint);
    return "blocked";
  }

  // Consume before the awaited audit write so a concurrent identical call in
  // the same turn observes the fingerprint as spent and stays blocked.
  consumeAgentApproval(fingerprint);
  if (!(await appendAutomaticApprovalDecisionRecord(state, fingerprint))) {
    deferAgentApproval(fingerprint);
    return "blocked";
  }

  // Policy-missing commands stay allowed for the rest of the session after
  // one automatic approval; dangerous actions remain one-use per retry cycle.
  if (isCommandDefaultDenyDecision(decision)) {
    recordSessionAgentAllow(fingerprint);
  }

  return "allowed";
}

// Agent mode never opens an approval prompt in any run mode (TUI included):
// GuardMe blocks with a short notification and the later-turn retry gate is
// the only path to an automatic allow-once.
function usesAgentApprovalMode(state: GuardMeSessionState): boolean {
  return state.config.config.approvalMode === "agent";
}

async function inspectWriteEditContentBeforeMutation(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  event: GuardedToolCallEvent,
  request: PolicyRequest,
  contract: GuardedToolContract,
): Promise<ToolCallBlockResult | undefined> {
  const snippets = await proposedContentSnippets(event, request, contract);
  for (const snippet of snippets) {
    const inspection = extractScriptCommandsFromContent({ path: snippet.path, content: snippet.content });
    const shellFacts = inspection.commands.some(({ context }) => context === "shell-script" || context === "heredoc-shell")
      ? analyzeScriptShellFacts(snippet.content, snippet.path ? dirname(resolvePath(request.cwd, snippet.path)) : request.cwd)
      : undefined;
    const blockResult = await evaluateScriptContentInspection(state, ctx, request, inspection, {
      sourceKind: "script-content",
      sourcePath: snippet.path,
      snippetLabel: snippet.label,
      ...(shellFacts ? { shellFacts } : {}),
    });
    if (blockResult) {
      return blockResult;
    }
  }
  return undefined;
}

async function inspectLocalScriptsBeforeExecution(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
): Promise<ToolCallBlockResult | undefined> {
  if (!request.command) {
    return undefined;
  }

  const approvedSegments = new Set<string>();
  for (const script of detectLocalScriptExecutions(request.command, request.nativeExecutables)) {
    const blockResult = await inspectLocalScriptBeforeExecution(state, ctx, request, script, new Set(), approvedSegments);
    if (blockResult) {
      return blockResult;
    }
  }

  for (const execution of detectInterpreterScriptExecutions(request.command)) {
    const blockResult = await inspectInterpreterScriptBeforeExecution(state, ctx, request, execution);
    if (blockResult) {
      return blockResult;
    }
  }

  for (const script of detectPackageScriptExecutions(request.command)) {
    const blockResult = await inspectPackageScriptBeforeExecution(state, ctx, request, script);
    if (blockResult) {
      return blockResult;
    }
  }

  return undefined;
}

async function inspectLocalScriptBeforeExecution(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  visitedScripts: Set<string> = new Set(),
  approvedSegments: Set<string> = new Set(),
): Promise<ToolCallBlockResult | undefined> {
  const read = await readScriptForInspection(state, ctx, request, script);
  if ("block" in read) {
    return read.block;
  }
  if ("skip" in read) {
    return undefined;
  }
  // The shell directory changes how a script's relative paths resolve, so it is part of the visit.
  const visitKey = `${read.path}\0${request.shellDirectory ?? ""}`;
  if (visitedScripts.has(visitKey)) {
    return undefined;
  }
  if (visitedScripts.size >= MAX_NESTED_SCRIPTS) {
    return uninspectableScriptBlock(state, ctx, request, script, script.rawPath, `Script '${script.rawPath}' is nested more than ${MAX_NESTED_SCRIPTS} scripts deep to inspect.`);
  }
  visitedScripts.add(visitKey);
  // `./tool.py` runs its interpreter, not the shell: inspect it as code.
  const language = script.via === "direct" ? interpreterScriptLanguage(read.path, read.content) : undefined;
  if (language) {
    return evaluateInterpreterAnalysis(state, ctx, request, script, analyzeInterpreterScript(read.content, language, script.rawPath), visitedScripts);
  }
  if (read.own && isShellScript(read.path, read.content, script.shellHint)) {
    return evaluateShellScriptAsCommand(state, ctx, request, script, read, visitedScripts, approvedSegments);
  }
  return evaluateScriptContentInspection(state, ctx, request, extractScriptCommandsFromContent({
    path: read.path,
    content: read.content,
    forceCommandBearing: true,
    shellHint: script.shellHint,
  }), {
    sourceKind: "local-script",
    sourcePath: script.rawPath,
    snippetLabel: script.invocation,
    shellHint: script.shellHint,
    scriptDirectory: dirname(read.path),
    shellFacts: analyzeScriptShellFacts(read.content, dirname(read.path)),
    visitedScripts,
    approvedSegments,
  });
}

// A shell script of the agent's own (in the project or the session scratch folder) is judged
// as its text typed as one command: the agent could type that text, so a stricter rule for the
// file only costs one dialog per line (52 for one tester script in Mission's potluck run,
// 2026-12-11). One decision covers the script; the scripts it runs are still inspected.
async function evaluateShellScriptAsCommand(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  read: { readonly path: string; readonly content: string },
  visitedScripts: Set<string>,
  approvedSegments: Set<string>,
): Promise<ToolCallBlockResult | undefined> {
  const shellFacts = analyzeScriptShellFacts(read.content, dirname(read.path));
  // Names the script assigns once to a literal path read as that path, as in line-by-line inspection.
  const original = read.content.replace(/^#![^\n]*/u, "");
  const text = resolveScriptDirnameZero(original, dirname(read.path))
    .split("\n")
    .map((line, index) => substituteResolvedVariables(line, index + 1, shellFacts.variables))
    .join("\n");
  if (text.trim() === "") {
    return undefined;
  }
  const mapped = await mapShellToolCallToPolicyRequest({ toolName: request.toolName, input: { command: text } }, request.cwd, state.homeDir, request.shellDirectory, original);
  if ("error" in mapped) {
    return uninspectableScriptBlock(state, ctx, request, script, script.rawPath, mapped.error);
  }
  const decision = evaluatePolicyRequest({
    policy: state.config.config,
    request: mapped.request,
    commandClassification: mapped.commandClassification,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  if (decision.outcome !== "deny") {
    const nestedBlock = await evaluateScriptContentInspection(state, ctx, request, extractScriptCommandsFromContent({
      path: read.path,
      content: read.content,
      forceCommandBearing: true,
      shellHint: script.shellHint,
    }), {
      sourceKind: "local-script",
      sourcePath: script.rawPath,
      snippetLabel: script.invocation,
      shellHint: script.shellHint,
      scriptDirectory: dirname(read.path),
      shellFacts,
      visitedScripts,
      approvedSegments,
      nestedScriptsOnly: true,
    });
    if (nestedBlock) {
      return nestedBlock;
    }
  }
  const handled = await handleEvaluatedDecision(state, ctx, mapped, decision, {
    entries: approvedSegments,
    wholeScript: { path: read.path, invocation: script.invocation },
  });
  return handled ? block(`GuardMe blocked local script ${script.rawPath} before execution.\n\n${handled.reason}`) : undefined;
}

// Scripts run by an inspected script (`./hello.sh` inside tests/test_hello.sh)
// pass the command check as in-project script runs, so their own content is
// inspected here. Revisits are skipped, and a chain deeper than this fails
// closed.
const MAX_NESTED_SCRIPTS = 16;

type ScriptReadResult =
  | { readonly content: string; readonly path: string; readonly own: boolean }
  | { readonly block: ToolCallBlockResult }
  | { readonly skip: true };

// Resolves, permission-checks and reads a script before it runs. A script
// that cannot be resolved or read fails closed through the uninspectable path.
async function readScriptForInspection(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
): Promise<ScriptReadResult> {
  const normalized = await normalizeTargets([script.rawPath], request.cwd, state.homeDir, true, request.shellDirectory);
  if ("error" in normalized) {
    return { block: await uninspectableScriptBlock(state, ctx, request, script, script.rawPath, normalized.error) };
  }
  const scriptTarget = normalized.targets[0];
  if (!scriptTarget) {
    return { skip: true };
  }

  const readRequest: PolicyRequest = {
    toolName: request.toolName,
    action: "read",
    cwd: request.cwd,
    targets: [scriptTarget],
    fingerprintSeed: `local-script-read:${script.rawPath}`,
  };
  const readDecision = evaluatePolicyRequest({
    policy: state.config.config,
    request: readRequest,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  const readBlock = await handlePolicyDecision(state, ctx, readRequest, readDecision);
  if (readBlock) {
    return { block: block(`GuardMe blocked local script inspection for ${script.rawPath}: ${readBlock.reason}`) };
  }

  const content = await readInspectableScriptContent(scriptTarget, script);
  if ("error" in content) {
    return { block: await uninspectableScriptBlock(state, ctx, request, script, scriptTarget.raw, content.error) };
  }
  const path = scriptTarget.canonicalPath ?? scriptTarget.absolutePath ?? script.rawPath;
  // The agent's own files: the project and the session scratch folder.
  const own = scriptTarget.isInsideProject === true || (request.scratchRoots ?? []).some((root) => isPathInside(root, path));
  return { content: content.content, path, own };
}

async function uninspectableScriptBlock(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  path: string,
  reason: string,
): Promise<ToolCallBlockResult> {
  const synthetic = localScriptUninspectableRequest(request, script, path, reason);
  const decision = evaluatePolicyRequest({
    policy: state.config.config,
    request: synthetic,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  return (await handlePolicyDecision(state, ctx, synthetic, decision)) ?? block(reason);
}

const MAX_GLOB_SCRIPT_FILES = 500;
const SCRIPT_GLOB_CHARACTERS = /[*?[{]/u;

async function inspectInterpreterScriptBeforeExecution(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  execution: InterpreterScriptExecution,
): Promise<ToolCallBlockResult | undefined> {
  if (!SCRIPT_GLOB_CHARACTERS.test(execution.rawPath)) {
    return inspectInterpreterScriptFile(state, ctx, request, execution);
  }
  // `node --test test/*.test.mjs`: the shell expands the glob, so every match runs.
  const matches = await expandScriptGlob(execution.rawPath, request.cwd);
  if (matches.length > MAX_GLOB_SCRIPT_FILES) {
    const script: LocalScriptExecution = { segmentId: execution.segmentId, rawPath: execution.rawPath, invocation: execution.invocation, shellHint: false, via: "direct" };
    return uninspectableScriptBlock(state, ctx, request, script, execution.rawPath, `Script glob '${execution.rawPath}' matches more than ${MAX_GLOB_SCRIPT_FILES} files to inspect.`);
  }
  for (const rawPath of matches) {
    const blockResult = await inspectInterpreterScriptFile(state, ctx, request, { ...execution, rawPath });
    if (blockResult) {
      return blockResult;
    }
  }
  return undefined;
}

async function expandScriptGlob(pattern: string, cwd: string): Promise<readonly string[]> {
  const matches: string[] = [];
  try {
    for await (const match of glob(pattern, { cwd })) {
      matches.push(match);
      if (matches.length > MAX_GLOB_SCRIPT_FILES) {
        break;
      }
    }
  } catch {
    return [];
  }
  return matches;
}

async function inspectInterpreterScriptFile(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  execution: InterpreterScriptExecution,
): Promise<ToolCallBlockResult | undefined> {
  const rawPath = await resolveInterpreterScriptPath(execution, request.cwd);
  const script: LocalScriptExecution = { segmentId: execution.segmentId, rawPath, invocation: execution.invocation, shellHint: false, via: "direct" };
  const read = await readScriptForInspection(state, ctx, request, script);
  if ("block" in read) {
    return read.block;
  }
  if ("skip" in read) {
    return undefined;
  }
  return evaluateInterpreterAnalysis(state, ctx, request, script, analyzeInterpreterScript(read.content, execution.language, rawPath));
}

const NODE_RESOLUTION_SUFFIXES = ["", ".js", ".mjs", ".cjs", ".ts", "/index.js", "/index.mjs", "/index.ts"];

// `node server` and `node .` resolve like require(); try the same suffixes so
// the file that will run is the one inspected.
async function resolveInterpreterScriptPath(execution: InterpreterScriptExecution, cwd: string): Promise<string> {
  if (execution.language !== "javascript") {
    return execution.rawPath;
  }
  for (const suffix of NODE_RESOLUTION_SUFFIXES) {
    if (await isRegularFile(resolvePath(cwd, expandHomePrefix(execution.rawPath) + suffix))) {
      return execution.rawPath + suffix;
    }
  }
  return execution.rawPath;
}

async function isRegularFile(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isFile();
  } catch {
    return false;
  }
}

function expandHomePrefix(path: string): string {
  return path === "~" || path.startsWith("~/") ? `${homedir()}${path.slice(1)}` : path;
}

const FINDING_SEVERITY_ORDER: Readonly<Record<string, number>> = { hard: 0, dangerous: 1 };

async function evaluateInterpreterAnalysis(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  analysis: InterpreterScriptAnalysis,
  visitedScripts: Set<string> = new Set(),
): Promise<ToolCallBlockResult | undefined> {
  const findings = [...analysis.findings].sort((a, b) => (FINDING_SEVERITY_ORDER[a.severity] ?? 1) - (FINDING_SEVERITY_ORDER[b.severity] ?? 1));
  for (const found of findings) {
    const synthetic = interpreterFindingRequest(request, script, found.line, found.marker, found.preview);
    const decision = scriptFindingDecision(state.config.config, synthetic, found.severity, found.reason, found.marker, currentWarnedFingerprints(state));
    const handled = await handlePolicyDecision(state, ctx, synthetic, decision);
    if (handled) {
      return block(`GuardMe blocked script ${script.rawPath} at line ${found.line} before execution: ${found.reason}. Code: ${redactSensitiveText(found.preview)}\n\n${handled.reason}`);
    }
  }

  const commandBlock = await evaluateScriptContentInspection(state, ctx, request, { commandBearing: analysis.commands.length > 0, commands: analysis.commands }, {
    sourceKind: "local-script",
    sourcePath: script.rawPath,
    snippetLabel: script.invocation,
    exactCommandAllow: false,
    visitedScripts,
  });
  if (commandBlock) {
    return commandBlock;
  }

  for (const access of analysis.pathAccesses) {
    const accessBlock = await evaluateInterpreterPathAccess(state, ctx, request, script, access);
    if (accessBlock) {
      return accessBlock;
    }
  }
  return undefined;
}

async function evaluateInterpreterPathAccess(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  access: InterpreterScriptAnalysis["pathAccesses"][number],
): Promise<ToolCallBlockResult | undefined> {
  const normalized = await normalizeTargets([access.path], request.cwd, state.homeDir, true);
  if ("error" in normalized) {
    return uninspectableScriptBlock(state, ctx, request, script, access.path, normalized.error);
  }
  const target = normalized.targets[0];
  if (!target) {
    return undefined;
  }
  const pathRequest: PolicyRequest = {
    toolName: request.toolName,
    action: access.action,
    cwd: request.cwd,
    targets: [{ ...target, action: access.action }],
    fingerprintSeed: `interpreter-script-path:${script.rawPath}:${access.line}:${access.path}`,
    reasonCode: "script-content-denied",
  };
  const decision = evaluatePolicyRequest({ policy: state.config.config, request: pathRequest, warnedFingerprints: currentWarnedFingerprints(state) });
  const handled = await handlePolicyDecision(state, ctx, pathRequest, decision);
  return handled
    ? block(`GuardMe blocked script ${script.rawPath} at line ${access.line} before execution: it would ${access.action} '${redactSensitiveText(access.path)}'. Code: ${redactSensitiveText(access.preview)}\n\n${handled.reason}`)
    : undefined;
}

function interpreterFindingRequest(parentRequest: PolicyRequest, script: LocalScriptExecution, line: number, marker: string, preview: string): PolicyRequest {
  return {
    toolName: parentRequest.toolName,
    action: "shell",
    cwd: parentRequest.cwd,
    command: script.invocation,
    targets: [{ kind: "tool", raw: `interpreter-script:${script.rawPath}:${line}:${marker}` }],
    riskHint: "dangerous",
    fingerprintSeed: `interpreter-script:${script.rawPath}:${marker}:${line}:${preview}`,
    reasonCode: "script-content-denied",
  };
}

async function evaluateScriptContentInspection(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  parentRequest: PolicyRequest,
  inspection: ScriptContentExtractionResult,
  source: ScriptContentInspectionOptions,
): Promise<ToolCallBlockResult | undefined> {
  if (!inspection.commandBearing) {
    return undefined;
  }

  if (inspection.uninspectable && !source.nestedScriptsOnly) {
    return handleUninspectableScriptContent(state, ctx, parentRequest, source, inspection.uninspectable.reason);
  }

  let shellDirectory = parentRequest.shellDirectory;
  const commands = inspection.commands.some(({ context }) => context === "heredoc-shell")
    ? [...inspection.commands].sort((a, b) => a.lineStart - b.lineStart)
    : inspection.commands;
  for (const command of commands) {
    const derived = await scriptCommandPolicyRequest(parentRequest, command, source, state.homeDir, shellDirectory);
    if ("error" in derived) {
      if (source.nestedScriptsOnly) {
        continue;
      }
      return handleUninspectableScriptContent(state, ctx, parentRequest, source, derived.error);
    }

    const lineBlock = await scriptLineBlock(state, ctx, derived, command, source);
    if (lineBlock === "skip") {
      continue;
    }
    if (lineBlock) {
      return lineBlock;
    }
    const nestedBlock = await inspectNestedLocalScripts(state, ctx, parentRequest, derived.request, source);
    if (nestedBlock) {
      return nestedBlock;
    }
    shellDirectory = trackedDirectoryChange(command, derived.request, source.shellFacts) ?? shellDirectory;
  }

  return undefined;
}

async function handleUninspectableScriptContent(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  parentRequest: PolicyRequest,
  source: ScriptInspectionSource,
  reason: string,
): Promise<ToolCallBlockResult | undefined> {
  const request = uninspectableContentRequest(parentRequest, source, reason);
  const decision = evaluatePolicyRequest({
    policy: state.config.config,
    request,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  return handlePolicyDecision(state, ctx, request, decision);
}

async function scriptLineBlock(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  derived: ClassifiedShellRequest,
  command: ExtractedScriptCommand,
  source: ScriptContentInspectionOptions,
): Promise<ToolCallBlockResult | "skip" | undefined> {
  const decision = source.nestedScriptsOnly ? undefined : evaluatePolicyRequest({
    policy: state.config.config,
    request: derived.request,
    commandClassification: derived.commandClassification,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  if (decision?.outcome !== "deny" && (source.visitedScripts || source.visitedPackageScripts) && derived.request.command) {
    const nested = await inspectNestedNodePackageScripts(state, ctx, derived.request, source.visitedPackageScripts);
    if (nested) return nested;
  }
  if (!decision) return undefined;
  // Package scripts may run tools without an allow rule, but not a shell or interpreter fed piped or downloaded code.
  if (source.allowCommandDefaultDeny && isCommandDefaultDenyDecision(decision) && !runsCodeFromInput(derived.request.command ?? "")) {
    return "skip";
  }
  const asked = askNowAfterAnApproval(state, derived, decision, source.approvedSegments);
  const approvals = { entries: source.approvedSegments };
  let handled = await handleScriptCommandDecision(state, ctx, derived.request, asked, approvals);
  if (!handled && isInspectionReview(asked)) {
    // Fresh consent satisfies the input check, not any separate danger or path check.
    const ordinary = ordinaryDecisionAfterReview(state, derived, source.allowCommandDefaultDeny);
    handled = await handleScriptCommandDecision(state, ctx, derived.request, ordinary, approvals);
  }
  return handled ? block(formatScriptContentBlockReason(source.sourceKind, source.sourcePath, command, handled.reason)) : undefined;
}

// A segment's first sighting is coached and only its retry asks the user. Once the user has
// approved a segment of this tool call they are at the dialog, so the next unknown segment asks at
// once: coaching each one costs the agent a rerun of the whole script per segment. Agent approval
// mode keeps its own first-attempt rule.
function askNowAfterAnApproval(
  state: GuardMeSessionState,
  derived: ClassifiedShellRequest,
  decision: PolicyDecision,
  approvedSegments: Set<string> | undefined,
): PolicyDecision {
  if (decision.outcome !== "coach" || isInspectionReview(decision) || (approvedSegments?.size ?? 0) === 0 || usesAgentApprovalMode(state)) {
    return decision;
  }
  return promptWithoutCoaching({
    policy: state.config.config,
    request: derived.request,
    commandClassification: derived.commandClassification,
    warnedFingerprints: currentWarnedFingerprints(state),
  }, decision);
}

// Repeated segments ask once per call; whole-script consent also binds the selected file and argv.
async function handleScriptCommandDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  decision: PolicyDecision,
  approvals?: ScriptApprovalCache,
): Promise<ToolCallBlockResult | undefined> {
  if (!approvals?.entries || decision.outcome !== "needs-user-decision" || isInspectionReview(decision)) {
    return handlePolicyDecision(state, ctx, request, decision);
  }
  const { entries, wholeScript } = approvals;
  const directory = request.shellDirectory ?? request.cwd;
  const command = request.command ?? "";
  const key = wholeScript
    ? JSON.stringify(["whole-script", directory, wholeScript.path, wholeScript.invocation, command, decision.fingerprint])
    : JSON.stringify(["segment", directory, command]);
  if (entries.has(key)) return undefined;
  const handled = await handlePolicyDecision(state, ctx, request, decision);
  if (!handled) entries.add(key);
  return handled;
}

// A `cd <path>` alone on a top-level line of an inspected shell script moves
// the shell directory for the lines after it. A `cd` inside a block, in a
// compound line, or to a path that does not exist leaves it unchanged.
function trackedDirectoryChange(command: ExtractedScriptCommand, request: PolicyRequest, facts: ScriptShellFacts | undefined): string | undefined {
  if (!facts?.topLevelLines.has(command.lineStart) || command.lineStart !== command.lineEnd) {
    return undefined;
  }
  const segments = extractExecutableCommandSegments(request.command ?? "");
  const [segment] = segments;
  if (segments.length !== 1 || !segment?.directExecutable) return undefined;
  const [name, operand, ...rest] = segment.argv;
  if (name !== "cd" || !operand || operand.startsWith("-") || rest.length > 0) {
    return undefined;
  }
  const target = request.targets.find((candidate): candidate is PathTarget => candidate.kind === "path" && candidate.raw === operand && candidate.directoryChange === true);
  if (!target?.exists) {
    return undefined;
  }
  // Keep project directories under cwd as given, so they compare with the (possibly symlinked) project root.
  return target.isInsideProject && target.projectRelativePath !== undefined ? resolvePath(request.cwd, target.projectRelativePath) : target.canonicalPath ?? target.absolutePath;
}

async function inspectNestedLocalScripts(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  parentRequest: PolicyRequest,
  lineRequest: PolicyRequest,
  source: ScriptContentInspectionOptions,
): Promise<ToolCallBlockResult | undefined> {
  const { command, shellDirectory } = lineRequest;
  if (!command || !source.visitedScripts) {
    return undefined;
  }
  const nestedRequest = shellDirectory ? { ...parentRequest, shellDirectory } : parentRequest;
  for (const script of detectLocalScriptExecutions(command)) {
    const blockResult = await inspectLocalScriptBeforeExecution(state, ctx, nestedRequest, script, source.visitedScripts, source.approvedSegments);
    if (blockResult) {
      return blockResult;
    }
  }
  return undefined;
}

interface ProposedContentSnippet {
  readonly path?: string;
  readonly content: string;
  readonly label: string;
}

async function proposedContentSnippets(
  event: GuardedToolCallEvent,
  request: PolicyRequest,
  contract: GuardedToolContract,
): Promise<readonly ProposedContentSnippet[]> {
  const record = isRecord(event.input) ? event.input : {};
  const targetPath = request.targets.find((target): target is PathTarget => target.kind === "path")?.raw;

  if (contract === "write") {
    const content = readStringProperty(record, "content");
    return content ? [{ path: targetPath, content, label: "write content" }] : [];
  }

  if (contract !== "edit") {
    return [];
  }

  const snippets: ProposedContentSnippet[] = [];
  const newText = readStringProperty(record, "newText");
  if (newText) {
    snippets.push({ path: targetPath, content: newText, label: "edit newText" });
  }

  const edits = Array.isArray(record.edits) ? record.edits : [];
  for (const [index, edit] of edits.entries()) {
    if (!isRecord(edit)) {
      continue;
    }
    const editNewText = readStringProperty(edit, "newText");
    if (editNewText) {
      snippets.push({ path: targetPath, content: editNewText, label: `edit[${index}].newText` });
    }
  }

  const reconstructed = await reconstructedEditContent(record, request);
  if (reconstructed) {
    snippets.push({ path: targetPath, content: reconstructed, label: "reconstructed edit content" });
  }

  return snippets;
}

async function reconstructedEditContent(input: Record<string, unknown>, request: PolicyRequest): Promise<string | undefined> {
  const pathTarget = request.targets.find((target): target is PathTarget => target.kind === "path");
  const path = pathTarget?.canonicalPath ?? pathTarget?.absolutePath;
  const edits = Array.isArray(input.edits) ? input.edits.filter(isRecord) : [];
  if (!path || edits.length === 0) {
    return undefined;
  }

  let stats: Awaited<ReturnType<typeof stat>>;
  try {
    stats = await stat(path);
  } catch {
    return undefined;
  }
  if (!stats.isFile() || stats.size > MAX_INSPECTABLE_SCRIPT_BYTES) {
    return undefined;
  }

  let content: string;
  try {
    content = await readFile(path, "utf8");
  } catch {
    return undefined;
  }
  if (content.includes("\0")) {
    return undefined;
  }

  for (const edit of edits) {
    const oldText = readStringProperty(edit, "oldText");
    const newText = readStringProperty(edit, "newText") ?? "";
    if (oldText === undefined) {
      continue;
    }
    const editedContent = applyUniqueTextEdit(content, oldText, newText);
    if (editedContent === undefined) {
      return undefined;
    }
    content = editedContent;
  }

  return content;
}

function applyUniqueTextEdit(content: string, oldText: string, newText: string): string | undefined {
  if (oldText === "") {
    return undefined;
  }
  const firstIndex = content.indexOf(oldText);
  if (firstIndex < 0) {
    return undefined;
  }
  const searchStart = firstIndex + oldText.length;
  if (content.slice(searchStart).includes(oldText)) {
    return undefined;
  }
  return `${content.slice(0, firstIndex)}${newText}${content.slice(searchStart)}`;
}

const MAX_INSPECTABLE_SCRIPT_BYTES = 256 * 1024;

async function readInspectableScriptContent(
  target: PathTarget,
  script: LocalScriptExecution,
): Promise<{ readonly content: string } | { readonly error: string }> {
  const path = target.canonicalPath ?? target.absolutePath;
  if (!path) {
    return { error: `Local script '${script.rawPath}' could not be resolved safely.` };
  }

  let stats: Awaited<ReturnType<typeof stat>>;
  try {
    stats = await stat(path);
  } catch (error) {
    return { error: `Local script '${script.rawPath}' could not be inspected: ${formatPathResolutionError(error)}.` };
  }

  if (!stats.isFile()) {
    return { error: `Local script '${script.rawPath}' is not a regular file.` };
  }
  if (stats.size > MAX_INSPECTABLE_SCRIPT_BYTES) {
    return { error: `Local script '${script.rawPath}' is too large to inspect safely.` };
  }

  try {
    const content = await readFile(path, "utf8");
    if (content.includes("\0")) {
      return { error: `Local script '${script.rawPath}' appears to be binary and cannot be inspected safely.` };
    }
    return { content };
  } catch (error) {
    return { error: `Local script '${script.rawPath}' could not be read for inspection: ${formatPathResolutionError(error)}.` };
  }
}

async function inspectNestedNodePackageScripts(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  visitedScripts: Set<string> | undefined,
): Promise<ToolCallBlockResult | undefined> {
  for (const script of detectPackageScriptExecutions(request.command ?? "")) {
    if (script.packageManager !== "node") continue;
    const blocked = await inspectPackageScriptBeforeExecution(state, ctx, request, script, visitedScripts);
    if (blocked) return blocked;
  }
  return undefined;
}

async function inspectPackageScriptBeforeExecution(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: PackageScriptExecution,
  visitedScripts: Set<string> = new Set(),
): Promise<ToolCallBlockResult | undefined> {
  if (script.packageManager !== "node") {
    const result = await inspectPackageScriptAt(state, ctx, request, script, visitedScripts);
    return result === "missing" ? undefined : result;
  }

  // Node searches from its working directory up to the nearest package.json.
  // Don't inspect an unrelated manifest if the call changes directories dynamically.
  if (script.changesDirectory || request.targets.some((target) => target.kind === "path" && target.directoryChange)) {
    return block("GuardMe cannot bind node --run to a package.json when the command changes directories. Run it from the intended working directory.");
  }
  let project: string;
  let directory: string;
  try {
    project = await realpath(request.cwd);
    directory = request.shellDirectory ? await realpath(request.shellDirectory) : project;
  } catch (error) {
    return block(`GuardMe could not resolve the working directory for node --run: ${formatPathResolutionError(error)}.`);
  }
  while (isPathInside(project, directory)) {
    const result = await inspectPackageScriptAt(state, ctx, request, script, visitedScripts, directory);
    if (result !== "missing") return result;
    if (directory === project) break;
    directory = dirname(directory);
  }
  return block("GuardMe could not find a package.json for node --run within the project.");
}

async function inspectPackageScriptAt(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: PackageScriptExecution,
  visitedScripts: Set<string>,
  directory?: string,
): Promise<ToolCallBlockResult | "missing" | undefined> {
  const normalized = await normalizeTargets([script.rawPath], request.cwd, state.homeDir, true, directory);
  if ("error" in normalized) {
    const synthetic = packageScriptUninspectableRequest(request, script, script.rawPath, normalized.error);
    const decision = evaluatePolicyRequest({
      policy: state.config.config,
      request: synthetic,
      warnedFingerprints: currentWarnedFingerprints(state),
    });
    return (await handlePolicyDecision(state, ctx, synthetic, decision)) ?? block(normalized.error);
  }

  const packageJsonTarget = normalized.targets[0];
  if (!packageJsonTarget) return "missing";

  // Package scripts run in their package directory while GuardMe resolves their
  // paths against this project, so a package outside it keeps the boundary like cd.
  const readRequest: PolicyRequest = {
    toolName: request.toolName,
    action: "read",
    cwd: request.cwd,
    targets: [{ ...packageJsonTarget, directoryChange: true }],
    fingerprintSeed: `package-script-read:${script.invocation}:${script.scriptName}`,
  };
  const readDecision = evaluatePolicyRequest({
    policy: state.config.config,
    request: readRequest,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  const readBlock = await handlePolicyDecision(state, ctx, readRequest, readDecision);
  if (readBlock) {
    return block(`GuardMe blocked package script inspection for ${script.invocation}: ${readBlock.reason}`);
  }

  const content = await readInspectablePackageJsonContent(packageJsonTarget, script);
  if ("missing" in content) return "missing";

  if ("error" in content) {
    const synthetic = packageScriptUninspectableRequest(request, script, packageJsonTarget.raw, content.error);
    const decision = evaluatePolicyRequest({
      policy: state.config.config,
      request: synthetic,
      warnedFingerprints: currentWarnedFingerprints(state),
    });
    const handled = await handlePolicyDecision(state, ctx, synthetic, decision);
    return handled ?? block(content.error);
  }

  const path = packageJsonTarget.canonicalPath ?? packageJsonTarget.absolutePath ?? script.rawPath;
  const inspection = extractScriptCommandsFromContent({ path, content: content.content });
  const scopedInspection = packageScriptInspection(inspection, script);
  if (!scopedInspection.commandBearing) return undefined;
  const key = `package:\0${path}\0${script.scriptName}`;
  if (visitedScripts.has(key) || visitedScripts.size >= MAX_NESTED_SCRIPTS) {
    return block("GuardMe could not inspect a recursive or deeply nested package script invocation.");
  }
  visitedScripts.add(key);
  try {
    const scriptRequest = { ...request, shellDirectory: dirname(packageJsonTarget.absolutePath ?? path) };
    return await evaluateScriptContentInspection(state, ctx, scriptRequest, scopedInspection, {
      sourceKind: "local-script",
      sourcePath: script.rawPath,
      snippetLabel: script.invocation,
      shellHint: true,
      allowCommandDefaultDeny: true,
      visitedPackageScripts: visitedScripts,
    });
  } finally {
    visitedScripts.delete(key);
  }
}

async function readInspectablePackageJsonContent(
  target: PathTarget,
  script: PackageScriptExecution,
): Promise<{ readonly content: string } | { readonly error: string } | { readonly missing: true }> {
  const path = target.canonicalPath ?? target.absolutePath;
  if (!path) {
    return { error: `package.json for '${script.invocation}' could not be resolved safely.` };
  }

  let stats: Awaited<ReturnType<typeof stat>>;
  try {
    stats = await stat(path);
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") {
      return { missing: true };
    }
    return { error: `package.json for '${script.invocation}' could not be inspected: ${formatPathResolutionError(error)}.` };
  }

  if (!stats.isFile()) {
    return { error: `package.json for '${script.invocation}' is not a regular file.` };
  }
  if (stats.size > MAX_INSPECTABLE_SCRIPT_BYTES) {
    return { error: `package.json for '${script.invocation}' is too large to inspect safely.` };
  }

  try {
    const content = await readFile(path, "utf8");
    if (content.includes("\0")) {
      return { error: `package.json for '${script.invocation}' appears to be binary and cannot be inspected safely.` };
    }
    return { content };
  } catch (error) {
    if (isNodeError(error) && error.code === "ENOENT") {
      return { missing: true };
    }
    return { error: `package.json for '${script.invocation}' could not be read for inspection: ${formatPathResolutionError(error)}.` };
  }
}

function packageScriptInspection(
  inspection: ScriptContentExtractionResult,
  script: PackageScriptExecution,
): ScriptContentExtractionResult {
  if (inspection.uninspectable) {
    return inspection;
  }

  // Unlike npm, Node does not run pre/post lifecycle scripts.
  const { scriptName, packageManager } = script;
  const scriptNames = packageManager === "node" ? new Set([scriptName]) : packageScriptNames(scriptName);
  const commands = inspection.commands.filter((command) => {
    const extractedName = packageJsonScriptName(command);
    return extractedName ? scriptNames.has(extractedName) : false;
  });

  return { commandBearing: commands.length > 0, commands };
}

function packageScriptNames(scriptName: string): ReadonlySet<string> {
  return new Set([`pre${scriptName}`, scriptName, `post${scriptName}`]);
}

function packageJsonScriptName(command: ExtractedScriptCommand): string | undefined {
  const match = /^package\.json script '(.+)'$/su.exec(command.label);
  return match?.[1];
}

async function scriptCommandPolicyRequest(
  parentRequest: PolicyRequest,
  command: ExtractedScriptCommand,
  source: ScriptInspectionSource,
  homeDir: string | undefined,
  shellDirectory?: string,
): Promise<ClassifiedShellRequest | { readonly error: string }> {
  const dirnameResolved = source.scriptDirectory ? resolveScriptDirnameZero(command.command, source.scriptDirectory) : command.command;
  const commandText = source.shellFacts ? substituteResolvedVariables(dirnameResolved, command.lineStart, source.shellFacts.variables) : dirnameResolved;
  const commandClassification = classifyShellWithProvenance(commandText, command.command);
  const targets = await shellCommandTargets(commandClassification, parentRequest.cwd, homeDir, shellDirectory);
  const classified = "error" in targets ? unresolvedShellPath(commandClassification, targets.error) : commandClassification;
  return {
    request: {
      toolName: parentRequest.toolName,
      action: commandClassification.primaryAction,
      cwd: parentRequest.cwd,
      command: commandText,
      ...shellProvenance(commandClassification, commandText, command.command),
      targets: [
        ...("error" in targets ? [] : targets.targets),
        { kind: "tool", raw: `${source.sourceKind}:${source.sourcePath ?? source.snippetLabel}:${command.lineStart}:${command.preview}` },
      ],
      riskHint: commandClassification.risk,
      fingerprintSeed: `${source.sourceKind}:${source.sourcePath ?? source.snippetLabel}:${command.context}:${command.lineStart}:${command.normalizedCommand}`,
      reasonCode: "script-content-denied",
      policyMissingReason: `${source.sourceKind === "local-script" ? "Local script" : "Proposed file content"} contains an unapproved command at line ${command.lineStart}: ${command.preview}.`,
      policyMissingGuidance: `Do not write or run generated scripts with unapproved commands. Use safe built-in tools when possible. ${ASK_BY_RETRY}`,
      policyMissingRecommendation: "Request user approval for the exact extracted command before retrying.",
      requiresExactCommandAllow: source.exactCommandAllow ?? true,
      ...(parentRequest.scratchRoots ? { scratchRoots: parentRequest.scratchRoots } : {}),
      ...(shellDirectory ? { shellDirectory } : {}),
    },
    commandClassification: classified,
  };
}

function uninspectableContentRequest(
  parentRequest: PolicyRequest,
  source: ScriptInspectionSource,
  reason: string,
): PolicyRequest {
  return {
    toolName: parentRequest.toolName,
    action: parentRequest.action,
    cwd: parentRequest.cwd,
    command: `${source.sourceKind}:${source.sourcePath ?? source.snippetLabel}`,
    targets: [{ kind: "tool", raw: `${source.sourceKind}:${source.sourcePath ?? source.snippetLabel}` }],
    riskHint: "medium",
    fingerprintSeed: `${source.sourceKind}:uninspectable:${source.sourcePath ?? source.snippetLabel}:${reason}`,
    reasonCode: source.sourceKind === "local-script" ? "local-script-uninspectable" : "script-content-denied",
    policyMissingReason: reason,
    policyMissingGuidance: "GuardMe could not inspect command-bearing content safely, so it failed closed. Ask the user before retrying or provide a smaller plain-text script.",
    policyMissingRecommendation: "Inspect the content with the user or rewrite it as safe, policy-approved steps.",
  };
}

function localScriptUninspectableRequest(
  parentRequest: PolicyRequest,
  script: LocalScriptExecution,
  path: string,
  reason: string,
): PolicyRequest {
  return {
    toolName: parentRequest.toolName,
    action: "shell",
    cwd: parentRequest.cwd,
    command: script.invocation,
    targets: [{ kind: "tool", raw: `local-script:${path}` }],
    riskHint: "medium",
    fingerprintSeed: `local-script-uninspectable:${path}:${reason}`,
    reasonCode: "local-script-uninspectable",
    policyMissingReason: reason,
    policyMissingGuidance: "GuardMe could not inspect the local script safely, so it failed closed. Ask the user to review the script or add a narrow policy rule after inspection.",
    policyMissingRecommendation: "Do not execute uninspectable local scripts without user approval.",
  };
}

function packageScriptUninspectableRequest(
  parentRequest: PolicyRequest,
  script: PackageScriptExecution,
  path: string,
  reason: string,
): PolicyRequest {
  return {
    toolName: parentRequest.toolName,
    action: "shell",
    cwd: parentRequest.cwd,
    command: script.invocation,
    targets: [{ kind: "tool", raw: `package-script:${path}:${script.scriptName}` }],
    riskHint: "medium",
    fingerprintSeed: `package-script-uninspectable:${path}:${script.scriptName}:${reason}`,
    reasonCode: "local-script-uninspectable",
    policyMissingReason: reason,
    policyMissingGuidance: "GuardMe could not inspect the package script safely, so it failed closed. Ask the user to review package.json or add a narrow policy rule after inspection.",
    policyMissingRecommendation: "Do not execute uninspectable package scripts without user approval.",
  };
}

function currentWarnedFingerprints(state: GuardMeSessionState): ReadonlySet<string> {
  return getGuardMeSessionState()?.warnings.warnedFingerprints ?? state.warnings.warnedFingerprints;
}

function isCommandDefaultDenyDecision(decision: PolicyDecision): boolean {
  return decision.matchedRules.some((rule) => rule.category === "commandDefaultDeny");
}

function formatScriptContentBlockReason(
  sourceKind: ScriptInspectionSourceKind,
  sourcePath: string | undefined,
  command: ExtractedScriptCommand,
  reason: string,
): string {
  const sourceLabel = sourceKind === "local-script" ? "local script" : "proposed file content";
  const location = sourcePath ? ` in ${sourcePath}` : "";
  return `GuardMe blocked ${sourceLabel}${location} at line ${command.lineStart} before execution/mutation. Extracted command: ${command.preview}.\n\n${reason}`;
}

export async function persistApprovalRuleIfRequested(
  state: GuardMeSessionState,
  request: PolicyRequest,
  userDecision: UserDecision,
  policyDecision: PolicyDecision,
): Promise<{ readonly saved: boolean; readonly reason: string; readonly persistedTo: PersistedPolicyTarget }> {
  if (!isPersistentUserDecision(userDecision)) {
    return { saved: true, reason: "No persistent rule requested.", persistedTo: "none" };
  }

  const refusal = isInspectionReview(policyDecision)
    ? "Inspection review is only available as consent for this call."
    : commandApprovalPersistenceRefusal(request, policyDecision);
  if (refusal) return { saved: false, persistedTo: "none", reason: refusal };

  let scope: "global" | "session" | "local" = "local";
  if (userDecision.endsWith("global")) {
    scope = "global";
  } else if (userDecision.endsWith("session")) {
    scope = "session";
  }
  if (scope === "local" && !state.projectTrusted) {
    return {
      saved: false,
      reason:
        "GuardMe cannot save a project rule because this project is not trusted: project-local policy is never loaded for untrusted projects, so the rule would silently have no effect. Trust the project from /guardme or save a global rule instead.",
      persistedTo: "none",
    };
  }
  const paths = state.config.paths;
  const policyPath = { global: paths.globalPolicyPath, local: paths.localPolicyPath, session: paths.sessionPolicyPath }[scope];
  const persistenceRequest = policyDecision.suggestedCommandRule && request.command
    ? { ...request, command: policyDecision.suggestedCommandRule, targets: [{ kind: "command" as const, raw: policyDecision.suggestedCommandRule, normalized: policyDecision.suggestedCommandRule }] }
    : request;
  const result = await persistUserDecisionRule({
    cwd: state.cwd,
    homeDir: state.homeDir,
    policyPath,
    scope,
    decision: userDecision,
    request: persistenceRequest,
    additionalCommandRules: policyDecision.additionalCommandRules,
    hardDenied: policyDecision.risk === "hard-denied",
    exactPath: policyDecision.risk === "dangerous",
    reason: `Saved from GuardMe approval decision '${userDecision}'.`,
  });

  return {
    saved: result.saved,
    reason: result.reason ?? (result.saved ? "Saved GuardMe policy rule." : "Unable to save GuardMe policy rule."),
    persistedTo: ({ global: "global-yaml", local: "local-yaml", session: "session" } as const)[scope],
  };
}

/** Picks up a rule another agent or the user saved while this session runs. */
async function reloadPolicyIfChanged(state: GuardMeSessionState): Promise<GuardMeSessionState> {
  // No signature: the state was not loaded from the policy files (tests).
  if (state.config.signature === undefined || (await policyFilesSignature(state.config.paths)) === state.config.signature) {
    return state;
  }
  await reloadPolicyAfterPersistentDecision(state, "session");
  return currentSessionStateFor(state) ?? state;
}

export async function reloadPolicyAfterPersistentDecision(
  state: GuardMeSessionState,
  persistedTo: PersistedPolicyTarget,
): Promise<void> {
  if (persistedTo === "none") {
    return;
  }

  const config = await loadGuardMeConfig({
    cwd: state.cwd,
    homeDir: state.homeDir,
    loadLocalPolicy: state.projectTrusted,
    environment: state.config.environment,
  });
  const diagnostics = [...state.settings.diagnostics, ...config.diagnostics, ...state.warnings.diagnostics];
  setGuardMeSessionState({
    ...state,
    config,
    diagnostics,
    degraded: diagnostics.some((diagnostic) => diagnostic.severity === "error"),
  });
}

export async function appendApprovalDecisionRecord(
  state: GuardMeSessionState,
  userDecision: UserDecision,
  persistedTo: PersistedPolicyTarget,
  fingerprint: string,
  details: { readonly toolName?: string; readonly target?: string; readonly rule?: string } = {},
): Promise<void> {
  const globalDecision = persistedTo === "global-yaml" || userDecision.endsWith("global") || (!state.projectTrusted && persistedTo === "none");
  const path = globalDecision ? state.warnings.paths.globalStatePath : state.warnings.paths.localStatePath;
  try {
    const record = await appendDecisionRecord(path, {
      fingerprint,
      scope: globalDecision ? "global" : "project",
      cwd: state.cwd,
      decision: userDecision,
      persistedTo,
      reason: `User selected ${userDecision}.`,
      ...details,
    });
    const currentState = currentSessionStateFor(state);
    if (!currentState) {
      return;
    }
    setGuardMeSessionState({
      ...currentState,
      warnings: {
        ...currentState.warnings,
        records: [...currentState.warnings.records, record],
      },
    });
  } catch (error) {
    recordStateWriteFailure(state, path, globalDecision ? "global" : "local", error);
  }
}

export async function appendAutomaticApprovalDecisionRecord(
  state: GuardMeSessionState,
  fingerprint: string,
  reason = "GuardMe agent mode automatically allowed this identical later-turn retry once.",
): Promise<boolean> {
  const globalDecision = !state.projectTrusted;
  const path = globalDecision ? state.warnings.paths.globalStatePath : state.warnings.paths.localStatePath;
  try {
    const record = await appendAutomaticDecisionRecord(path, {
      fingerprint,
      scope: globalDecision ? "global" : "project",
      cwd: state.cwd,
      reason,
    });
    const currentState = currentSessionStateFor(state);
    if (!currentState) {
      return false;
    }
    setGuardMeSessionState({
      ...currentState,
      warnings: {
        ...currentState.warnings,
        records: [...currentState.warnings.records, record],
      },
    });
    return true;
  } catch (error) {
    recordStateWriteFailure(state, path, globalDecision ? "global" : "local", error);
    return false;
  }
}

export async function persistCoachingWarningIfNeeded(
  state: GuardMeSessionState,
  request: PolicyRequest,
  decision: PolicyDecision,
): Promise<void> {
  if (decision.outcome !== "coach" && decision.outcome !== "deny") {
    return;
  }

  const fingerprint = decision.outcome === "coach" ? decision.fingerprint : createPolicyFingerprint(request);
  const stateScope = state.projectTrusted ? "project" : "global";
  const statePath = state.projectTrusted ? state.warnings.paths.localStatePath : state.warnings.paths.globalStatePath;
  let record: Awaited<ReturnType<typeof appendWarningRecord>>;
  try {
    record = await appendWarningRecord(statePath, {
      fingerprint,
      scope: stateScope,
      cwd: state.cwd,
      toolName: request.toolName,
      action: request.action,
      risk: decision.risk,
      target: describePolicyRequestTarget(request),
      reason: decision.reason,
      matchedRules: decision.matchedRules,
      ...(decision.reasonCode ? { reasonCode: decision.reasonCode } : {}),
    });
  } catch (error) {
    recordStateWriteFailure(state, statePath, stateScope === "global" ? "global" : "local", error);
    return;
  }

  const currentState = currentSessionStateFor(state);
  if (!currentState) {
    return;
  }

  const warningCounts = new Map(currentState.warnings.warningCounts);
  warningCounts.set(record.fingerprint, (warningCounts.get(record.fingerprint) ?? 0) + Math.max(record.count, 1));
  setGuardMeSessionState({
    ...currentState,
    warnings: {
      ...currentState.warnings,
      records: [...currentState.warnings.records, record],
      warnedFingerprints: new Set(warningCounts.keys()),
      warningCounts,
    },
  });
}

function recordStateWriteFailure(
  state: GuardMeSessionState,
  path: string,
  sourceKind: StateFileSourceKind,
  error: unknown,
): void {
  const diagnostic: PolicyDiagnostic = {
    severity: "error",
    code: "state.writeFailed",
    message: `Unable to write GuardMe state file: ${formatStateWriteError(error)}`,
    source: { kind: sourceKind, path },
    path,
  };
  const currentState = currentSessionStateFor(state);
  if (!currentState) {
    return;
  }
  const diagnostics = [...currentState.diagnostics, diagnostic];
  setGuardMeSessionState({
    ...currentState,
    diagnostics,
    degraded: true,
  });
}

function currentSessionStateFor(state: GuardMeSessionState): GuardMeSessionState | undefined {
  const currentState = getGuardMeSessionState();
  return currentState?.cwd === state.cwd ? currentState : undefined;
}

function refreshGuardMeStatus(ctx: GuardedToolCallContext): void {
  const currentState = getGuardMeSessionState();
  if (!currentState) {
    return;
  }
  ctx.ui?.setStatus?.(EXTENSION_STATUS_KEY, formatGuardMeStatus(currentState));
}

function policyDecisionToToolBlock(request: PolicyRequest, decision: PolicyDecision): ToolCallBlockResult | undefined {
  if (decision.outcome === "allow") {
    return undefined;
  }

  if (decision.outcome === "coach") {
    const reason = `${decision.reason}\n\nGuardMe coaching: ${decision.guidance}`;
    recordDecisionGuidance(request, decision, decision.guidance);
    return block(reason);
  }

  if (decision.outcome === "needs-user-decision") {
    const guidance = "GuardMe requires user approval for this action before it can run.";
    recordDecisionGuidance(request, decision, guidance);
    return block(`${decision.reason}\n\n${guidance}`);
  }

  recordDecisionGuidance(request, decision, "Use safe built-in tools, narrow the request, or ask the user to update GuardMe policy.");
  return block(decision.reason);
}

function recordDecisionGuidance(request: PolicyRequest, decision: PolicyDecision, guidance: string): void {
  recordGuardMeGuidance({
    toolName: request.toolName,
    action: request.action,
    risk: decision.risk,
    reason: redactSensitiveText(decision.reason),
    guidance: redactSensitiveText(guidance),
    matchedRules: decision.matchedRules,
    target: redactSensitiveText(describePolicyRequestTarget(request)),
    ...(decision.reasonCode ? { reasonCode: decision.reasonCode } : {}),
  });
}

function isPersistentUserDecision(decision: UserDecision): boolean {
  return !decision.endsWith("-once");
}

function isEditMutationContract(contract: GuardedToolContract): boolean {
  return contract === "write" || contract === "edit";
}

function toolContractToAction(contract: GuardedToolContract): PolicyAction {
  if (contract === "write") {
    return "write";
  }
  if (contract === "edit") {
    return "edit";
  }
  if (contract === "find" || contract === "ls") {
    return "list";
  }
  return "read";
}

// A custom tool mapped onto a contract (guardedTools) that names no path works on the
// project, as find, ls and grep do: checked against its root rather than refused.
function extractToolPathValues(contract: GuardedToolContract, input: unknown, mapped = false): readonly string[] {
  const record = isRecord(input) ? input : {};
  const candidates: string[] = [];

  for (const key of ["path", "file", "filePath", "newFilePath", "target", "directory", "dir", "cwd"] as const) {
    const value = record[key];
    if (typeof value === "string" && value.trim() !== "") {
      candidates.push(value);
    }
  }

  for (const key of ["paths", "files", "targets", "directories"] as const) {
    const value = record[key];
    if (Array.isArray(value)) {
      candidates.push(...value.filter((item): item is string => typeof item === "string" && item.trim() !== ""));
    }
  }

  if (candidates.length === 0 && (mapped || contract === "find" || contract === "ls" || contract === "grep")) {
    candidates.push(".");
  }

  return [...new Set(candidates)];
}

// Use access provenance from classification, not executable-segment membership:
// wrappers and groups can redirect a path that another segment only reads.
// Keep every action for that path, and scan protected descendants only for
// delete/move/rename accesses. Legacy targets without provenance stay conservative
// by falling back to the command's primary action.
async function shellCommandTargets(
  commandClassification: ReturnType<typeof classifyShellCommand>,
  cwd: string,
  homeDir: string | undefined,
  baseDirectory?: string,
): Promise<{ readonly targets: readonly PathTarget[] } | { readonly error: string }> {
  if (commandClassification.pathAccesses.some(({ unresolvedRedirect }) => unresolvedRedirect)) {
    return { error: UNRESOLVED_REDIRECT_REASON };
  }
  const normalized = await normalizeTargets(commandClassification.targetPaths, cwd, homeDir, true, baseDirectory);
  if ("error" in normalized) {
    return normalized;
  }
  const segments = extractExecutableCommandSegments(commandClassification.rawCommand);
  const targets: PathTarget[] = [];
  for (const target of normalized.targets) {
    const accesses = commandClassification.pathAccesses.filter((access) => access.rawPath === target.raw);
    const actions = new Set(accesses.map((access) => access.action));
    // Only a path every access merely tests may skip the outside-project gate.
    const existenceCheck = accesses.length > 0 && accesses.every((access) => access.existenceOnly);
    const directoryChange = accesses.some((access) => access.directoryChange);
    const marked = { ...target, ...(existenceCheck ? { existenceCheck: true } : {}), ...(directoryChange ? { directoryChange: true } : {}) };
    targets.push(...(actions.size > 0 ? [...actions].map((action) => ({ ...marked, action })) : [marked]));
  }
  const mutationTargets = await protectedMutationDescendantTargets(commandClassification.primaryAction, targets);
  const searchTargets = await outsideSearchTargets(targets, recursiveSearchRoots(segments));
  return { targets: [...searchTargets.targets, ...protectedShellDiscoveryTargets(segments), ...mutationTargets, ...searchTargets.descendants] };
}

/**
 * Marks recursive content roots. For ordinary outside-project roots, keep
 * the existing bounded discovery scan and its separate approval gate.
 */
async function outsideSearchTargets(
  targets: readonly PathTarget[],
  roots: readonly RecursiveSearchRoot[],
): Promise<{ readonly targets: readonly PathTarget[]; readonly descendants: readonly PathTarget[] }> {
  if (roots.length === 0) {
    return { targets, descendants: [] };
  }
  const groups = await Promise.all(targets.map((target) => outsideSearchTarget(target, roots)));
  return { targets: groups.map((group) => group.target), descendants: groups.flatMap((group) => group.descendants) };
}

async function outsideSearchTarget(
  target: PathTarget,
  roots: readonly RecursiveSearchRoot[],
): Promise<{ readonly target: PathTarget; readonly descendants: readonly PathTarget[] }> {
  const root = roots.find((entry) => entry.raw === target.raw);
  if (!root || (target.action !== undefined && target.action !== "read")) {
    return { target, descendants: [] };
  }
  const marked = { ...target, recursiveSearch: true, searchIncludesHidden: root.includesHidden };
  const protectedRoot = [target.raw, target.absolutePath, target.canonicalPath].some((path) => path !== undefined && isProcessEnvironmentSearchRoot(path));
  // The evaluator denies protected roots outright. Do not start discovery there.
  const descendants = target.isInsideProject || protectedRoot ? [] : await protectedSearchDescendantTargets(target, root.includesHidden);
  return { target: marked, descendants };
}

async function protectedSearchDescendantTargets(target: PathTarget, includesHidden: boolean): Promise<readonly PathTarget[]> {
  if (!target.exists || !target.canonicalPath) {
    return [];
  }
  const rootPath = target.canonicalPath;
  const found = await protectedMutationDescendantPaths(rootPath);
  return found
    .filter((childPath) => isProtectedDiscoveryEntry(basename(childPath)) && (includesHidden || !isHiddenBelow(rootPath, childPath)))
    .map((childPath) => ({
      kind: "path" as const,
      raw: childPath,
      absolutePath: childPath,
      canonicalPath: childPath,
      exists: true,
      ...(target.projectRoot ? { projectRoot: target.projectRoot } : {}),
      isInsideProject: false,
      discovery: true,
      action: "read" as const,
    }));
}

async function protectedMutationDescendantTargets(
  action: PolicyAction,
  targets: readonly PathTarget[],
): Promise<readonly PathTarget[]> {
  const groups = await Promise.all(targets.map((target) => protectedMutationTargetDescendants(action, target)));
  return groups.flat();
}

async function protectedMutationTargetDescendants(action: PolicyAction, target: PathTarget): Promise<readonly PathTarget[]> {
  const protectedTargets: PathTarget[] = [];
  const targetAction = target.action ?? action;
  if (targetAction !== "delete" && targetAction !== "move" && targetAction !== "rename") {
    return [];
  }
  if (!target.exists || !target.canonicalPath) {
    return [];
  }
  for (const childPath of await protectedMutationDescendantPaths(target.canonicalPath)) {
    protectedTargets.push({
      kind: "path",
      raw: childPath,
      absolutePath: childPath,
      canonicalPath: childPath,
      exists: true,
      projectRoot: target.projectRoot,
      isInsideProject: target.isInsideProject,
      action: targetAction,
    });
  }
  return protectedTargets;
}

// Broad search commands themselves are allowed; only searches that hunt for
// credential-like file names (e.g. `find -name '.env*'`, a grep glob of
// `*secret*`) are flagged, and the evaluator approval-gates them.
function protectedShellDiscoveryTargets(segments: readonly ExecutableCommandSegment[]): readonly PathTarget[] {
  const protectedTargets: PathTarget[] = [];
  for (const segment of segments) {
    if (basename(segment.argv[0] ?? "").toLowerCase() !== "find") {
      continue;
    }
    const pattern = shellFindPattern(segment.argv);
    if (pattern && isCredentialLikeDiscoveryPattern(pattern)) {
      protectedTargets.push({ kind: "path", raw: pattern, discovery: true, action: segment.action });
    }
  }
  return protectedTargets;
}

function shellFindPattern(tokens: readonly string[]): string | undefined {
  const findIndex = tokens.findIndex((token) => basename(token).toLowerCase() === "find");
  if (findIndex < 0) {
    return undefined;
  }
  for (let index = findIndex + 1; index < tokens.length - 1; index += 1) {
    const token = tokens[index];
    if (token === "-name" || token === "-iname" || token === "-path" || token === "-ipath" || token === "-wholename") {
      return tokens[index + 1];
    }
  }
  return undefined;
}

function protectedDiscoveryTargets(toolName: string, input: unknown): readonly PathTarget[] {
  if (toolName !== "grep" && toolName !== "find") {
    return [];
  }

  const scopedPattern = toolName === "grep" ? readStringProperty(input, "glob") : readStringProperty(input, "pattern");
  if (scopedPattern && isCredentialLikeDiscoveryPattern(scopedPattern)) {
    return [{ kind: "path", raw: scopedPattern, discovery: true }];
  }
  return [];
}

const MAX_PROTECTED_MUTATION_SCAN_DEPTH = 8;
const MAX_PROTECTED_MUTATION_SCAN_ENTRIES = 4096;

async function protectedMutationDescendantPaths(directoryPath: string): Promise<readonly string[]> {
  const scan: ProtectedMutationScan = {
    protectedPaths: [],
    queue: [{ path: directoryPath, depth: 0 }],
    scannedEntries: 0,
  };

  // Each directory updates the shared queue and entry budget before the next is selected.
  for await (const _ of scanProtectedMutationDirectories(scan)) {
    // Consume the bounded sequential traversal.
  }

  return [...new Set(scan.protectedPaths)];
}

async function* scanProtectedMutationDirectories(scan: ProtectedMutationScan): AsyncGenerator<void> {
  for (let index = 0; index < scan.queue.length && scan.scannedEntries < MAX_PROTECTED_MUTATION_SCAN_ENTRIES; index += 1) {
    yield scanProtectedMutationDirectory(scan.queue[index]!, scan);
  }
}

interface ProtectedMutationScan {
  readonly protectedPaths: string[];
  readonly queue: { readonly path: string; readonly depth: number }[];
  scannedEntries: number;
}

async function scanProtectedMutationDirectory(
  current: { readonly path: string; readonly depth: number },
  scan: ProtectedMutationScan,
): Promise<void> {
  for (const entry of await readDirectoryDirents(current.path)) {
    if (scan.scannedEntries >= MAX_PROTECTED_MUTATION_SCAN_ENTRIES) {
      break;
    }
    scan.scannedEntries += 1;
    recordProtectedMutationEntry(current, entry, scan);
  }
}

function recordProtectedMutationEntry(
  current: { readonly path: string; readonly depth: number },
  entry: Dirent<string>,
  scan: ProtectedMutationScan,
): void {
  const childPath = join(current.path, entry.name);
  if (isProtectedMutationEntry(entry.name)) {
    scan.protectedPaths.push(childPath);
    return;
  }
  if (entry.isDirectory() && current.depth < MAX_PROTECTED_MUTATION_SCAN_DEPTH) {
    scan.queue.push({ path: childPath, depth: current.depth + 1 });
  }
}

async function readDirectoryDirents(directoryPath: string): Promise<Dirent<string>[]> {
  try {
    return await readdir(directoryPath, { withFileTypes: true });
  } catch {
    return [];
  }
}

function isProtectedMutationEntry(entry: string): boolean {
  const lower = entry.toLowerCase();
  return (
    lower === ".git" ||
    lower === "package-lock.json" ||
    lower === "pnpm-lock.yaml" ||
    lower === "yarn.lock" ||
    lower.startsWith(".env.") ||
    isProtectedDiscoveryEntry(entry)
  );
}

function isProtectedDiscoveryEntry(entry: string): boolean {
  const lower = entry.toLowerCase();
  return (
    isProtectedEnvFileSegment(lower) ||
    lower === ".npmrc" ||
    lower === ".pypirc" ||
    lower === ".netrc" ||
    lower === ".ssh" ||
    lower === ".gnupg" ||
    lower === ".1password" ||
    lower === ".aws" ||
    lower === ".azure" ||
    containsCredentialKeyword(lower)
  );
}

function isCredentialLikeDiscoveryPattern(pattern: string): boolean {
  const lower = pattern.toLowerCase();
  const basename = lower.replaceAll("\\", "/").split("/").pop() ?? lower;
  return (
    isProtectedDiscoveryEntry(basename) ||
    isProtectedEnvDiscoveryPattern(lower) ||
    lower.includes(".npmrc") ||
    lower.includes(".pypirc") ||
    lower.includes(".netrc") ||
    lower.includes(".ssh") ||
    lower.includes(".gnupg") ||
    lower.includes(".1password") ||
    lower.includes(".aws") ||
    lower.includes(".azure") ||
    lower.includes(".config/gcloud") ||
    lower.includes(".docker/config.json") ||
    lower.includes("credential") ||
    lower.includes("secret") ||
    lower.includes("token")
  );
}

function isProtectedEnvDiscoveryPattern(pattern: string): boolean {
  return pattern
    .replaceAll("\\", "/")
    .split("/")
    .filter(Boolean)
    .some(isProtectedEnvFileSegment);
}

async function normalizeTargets(
  pathValues: readonly string[],
  cwd: string,
  homeDir?: string,
  shellExpansion = false,
  baseDirectory?: string,
  piTool?: string,
): Promise<{ readonly targets: readonly PathTarget[] } | { readonly error: string }> {
  const targets: PolicyTarget[] = [];
  for (const pathValue of pathValues) {
    try {
      const normalized = await normalizePolicyPath(pathValue, { cwd, shellExpansion, ...(homeDir ? { homeDir } : {}), ...(baseDirectory ? { baseDirectory } : {}) });
      if (piTool && !(await agreesWithPiPath(normalized, piTool === "read"))) {
        return { error: "GuardMe could not verify the Pi tool destination agrees with the checked path. Blocking by default." };
      }
      targets.push(pathTargetFromNormalizedPath(normalized));
    } catch (error) {
      return { error: `GuardMe could not safely resolve one or more tool paths (${formatPathResolutionError(error)}). Blocking by default.` };
    }
  }
  return { targets: targets.filter((target): target is PathTarget => target.kind === "path") };
}

function toApprovalContext(
  ctx: GuardedToolCallContext,
  approvalMode: ApprovalUiContext["approvalMode"],
  rule: ApprovalRule,
): ApprovalUiContext {
  return {
    cwd: ctx.cwd,
    hasUI: ctx.hasUI,
    mode: ctx.mode,
    approvalMode,
    rule,
    ui: isRecord(ctx.ui) ? ctx.ui : {},
  } as ApprovalUiContext;
}

function describePolicyRequestTarget(request: PolicyRequest): string {
  if (request.command) {
    return request.command;
  }
  const targets = request.targets.map((target) => target.raw).filter(Boolean);
  return targets.length > 0 ? targets.join(", ") : `${request.toolName}:${request.action}`;
}

function formatPathResolutionError(error: unknown): string {
  if (isNodeError(error) && typeof error.code === "string") {
    return error.code;
  }
  return error instanceof Error ? error.name : "unknown error";
}

function formatStateWriteError(error: unknown): string {
  if (error instanceof Error) {
    return error.message;
  }
  return String(error);
}

function readStringProperty(input: unknown, key: string): string | undefined {
  if (!isRecord(input)) {
    return undefined;
  }
  const value = input[key];
  return typeof value === "string" && value.trim() !== "" ? value : undefined;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isNodeError(error: unknown): error is NodeJS.ErrnoException {
  return typeof error === "object" && error !== null && "code" in error;
}

function block(reason: string): ToolCallBlockResult {
  return { block: true, reason };
}
