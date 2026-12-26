import type { ExtensionAPI } from "@earendil-works/pi-coding-agent";
import { realpathSync, type Dirent } from "node:fs";
import { readFile, readdir, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, isAbsolute, join, relative as relativePath, resolve as resolvePath } from "node:path";

import { BUILT_IN_GUARDED_TOOLS, EXTENSION_STATUS_KEY, type GuardedToolContract } from "../constants.ts";
import type { MadeLink, PathTarget, PolicyAction, PolicyDecision, PolicyDiagnostic, PolicyRequest, PolicyTarget, ShellArgument, UserDecision } from "../policy/action.ts";
import { archiveCall, extractedPaths, listArchive, type ArchiveCall, type ArchiveListing } from "../policy/archive-contents.ts";
import { readAwkProgram } from "../policy/awk-program.ts";
import { bareOutput } from "../policy/bare-outputs.ts";
import { buildsBefore } from "../policy/build-commands.ts";
import { linkFollower, symbolicLinks, type EarlierChange, type LinkUse, type LinkedCopy } from "../policy/call-links.ts";
import { linkCall } from "../policy/utility-access.ts";
import {
  carriedCommandsOf,
  carriedCommandTexts,
  classifyShellCommand,
  detectAwkProgramFiles,
  detectLocalScriptExecutions,
  detectPackageScriptExecutions,
  detectSedScriptFiles,
  extractCommandWords,
  extractExecutableCommandSegments,
  resolveInitialShellProgram,
  RUNTIME_CHILD_REVIEW,
  runsCodeFromInput,
  selectRuntimeFileInvocation,
  shellLoopLists,
  type CommandPathAccess,
  type CommandWords,
  type ExecutableCommandSegment,
  type LocalScriptExecution,
  type PackageScriptExecution,
  type ShellLoopList,
} from "../policy/commands.ts";
import { ASK_BY_RETRY, askInsteadOfCoaching, createPolicyFingerprint, evaluatePolicyRequest, isAgentAutomaticApprovalEligible, scriptFindingDecision, type EvaluatePolicyRequestOptions } from "../policy/evaluate.ts";
import {
  analyzeInterpreterScript,
  detectHeredocPrograms,
  detectInlineInterpreterPrograms,
  detectInterpreterScriptExecutions,
  COMPUTED_ARGUMENT,
  extractedCommand,
  interpreterScriptLanguage,
  isControlPath,
  type InterpreterScriptAnalysis,
  type ScriptFinding,
  type InterpreterScriptExecution,
  type ScriptPathAccess,
} from "../policy/interpreter-scripts.ts";
import { agreesWithPiPath, expandHome, expandStableShellVariables, hideChangedHome, isPathInside, isPathPermissionError, isProcessEnvironmentSearchRoot, normalizePolicyPath, pathTargetFromNormalizedPath, resolveScriptDirnameZero, type NormalizePolicyPathOptions, namedPart, toPosixPath } from "../policy/paths.ts";
import { shownOutputSource } from "../policy/terraform-output.ts";
import { changesContent, fileWrites } from "../policy/written-files.ts";
import { expandGlob, gitIgnoredPaths, namesInEnteredFolders, namesOnlyInEnteredFolders, nativeExecutableTokens, runtimeFileOperands, scriptStartFolders, segmentFolders, sessionScratchRoots, shellArguments, trackedRemovalTargets } from "../policy/shell-target-facts.ts";
import { analyzeScriptShellFacts, substituteResolvedVariables, type ScriptShellFacts } from "../policy/script-variables.ts";
import { writeOutDockerWords } from "../policy/docker-words.ts";
import { findNames, findOnlyLists } from "../policy/name-words.ts";
import { writeOutListedFiles, type WrittenOutCommand } from "../policy/listed-files.ts";
import { type SegmentFolder, type WrittenOutPatterns, braceChoices, braceRange, wildcardFiles, writeOutReadPatterns } from "../policy/shell-patterns.ts";
import { codeInputSignalReason, withOwnSignals } from "../policy/code-signals.ts";
import { extensionFiles, piExtensions } from "../policy/pi-session.ts";
import { ownSignalReason } from "../policy/process-signals.ts";
import { typedIntoPiReason } from "../policy/terminal-keys.ts";
import { passesInStartedCode, type LenientlyJudged } from "../policy/started-code.ts";
import { assignedTexts, expandAssignedPathVariables, mktempFolders } from "../policy/temp-variables.ts";
import {
  MAX_TREE_ENTRIES,
  TreeCoverageError,
  copiedTargets,
  copyDestinationRoots,
  expandTreeAccess,
  freshRootFinder,
  holdsFiles,
  isFolder,
  landedTarget,
  namingOfContents,
  pathSettler,
  reachedTarget,
  recursiveSearchRoots,
  searchedNames,
  unseenLandings,
  walkTree,
  type RecursiveSearchRoot,
  type TreeBudget,
} from "../policy/recursive-search.ts";
import { containsCredentialKeyword, credentialFolder, isProtectedEnvFileSegment, secretNaming } from "../policy/sensitive-paths.ts";
import { redactSensitiveText } from "../policy/redact.ts";
import { hiddenMarkersIn } from "../policy/secret-values.ts";
import { printedSecretVariable, scriptTracing, secretPrintReason } from "../policy/secret-env.ts";
import { readSedScript } from "../policy/sed-script.ts";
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
  beginGuardMeAgentTurn,
  formatGuardMeStatus,
  getGuardMeSessionState,
  getLastKnownGuardedTools,
  recordSessionAgentAllow,
  recordGuardMeGuidance,
  setGuardMeSessionState,
  type GuardMeSessionState,
} from "./session-store.ts";
import { markersShownFor } from "./register-redaction.ts";
import { blockAgentCall, noteAgentAsk, openApprovalParts, otherAgentAsks, releaseAgentParts, type AgentAsk } from "./agent-approvals.ts";
import { hasPersonApproval, noteEnvironmentListing, notePersonApproval, noteShownOutput, withCallFacts } from "./call-facts.ts";
import { markEnvironmentListing } from "./environment-listings.ts";
import { markShownOutput, type ShownOutput } from "./shown-outputs.ts";

export interface GuardedToolCallEvent {
  readonly toolName: string;
  readonly input: unknown;
  readonly toolCallId?: string;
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

const CLOSED_PATH_RULES: ReadonlySet<string> = new Set(["denyPaths", "zeroAccessPaths", "protectedCredentialPaths"]);
const READ_BUT_NOT_CHANGE = "You can read this path but not change it this way. Leave it as it is, and say in your answer which change it needs.";

function protectedPathAlternative({ outcome, reason, matchedRules }: PolicyDecision): string | undefined {
  if (outcome !== "deny") return undefined;
  const closed = matchedRules.find(({ category }) => CLOSED_PATH_RULES.has(category));
  if (closed?.actions !== undefined && !closed.actions.includes("read")) return READ_BUT_NOT_CHANGE;
  if (closed || /credential-like/i.test(reason)) {
    return /(?:^|[/\s'"=@])\.env\b/u.test(reason)
      ? "Work without its content: the programs of the project load this file themselves, and a template such as .env.example can be read. If a setting is missing, say so in your answer."
      : "Another tool is refused for this path too. Work without it, and say in your answer which step needs it.";
  }
  const isUnder = (kind: string) => matchedRules.some(({ category }) => category === kind);
  if (isUnder("noDeletePaths")) return "Leave this path where it is, and say in your answer if it has to change.";
  return isUnder("readOnlyPaths") ? READ_BUT_NOT_CHANGE : undefined;
}

function agentModeAlternative(decision: PolicyDecision): string {
  const reason = decision.reason;
  if (/environment variables|process or thread environment/i.test(reason)) {
    return "Environment values are never shown to agents; use the values your instructions give.";
  }
  const alternative = protectedPathAlternative(decision);
  if (alternative !== undefined) return alternative;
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
  readonly exactCommandAllow?: boolean;
  readonly nestedScriptsOnly?: boolean;
  readonly scriptDirectory?: string;
  readonly shellFacts?: ScriptShellFacts;
  readonly tracedBy?: string;
}

interface ScriptContentInspectionOptions extends ScriptInspectionSource {
  readonly shellHint?: boolean;
  readonly allowCommandDefaultDeny?: boolean;
  readonly visitedScripts?: Set<string>;
  readonly visitedPackageScripts?: Set<string>;
  readonly approvedSegments?: Set<string>;
}

let approvalEvents: Pick<ExtensionAPI["events"], "emit"> | undefined;
let approvalEventId = 0;
interface DryRun {
  readonly refusesFinalAsks: boolean;
  asks: boolean;
  finalAsk: boolean;
  readonly ignoresAsks?: true;
  readonly judges?: LenientlyJudged;
}

function refusalsOnly(state: GuardMeSessionState, judges: DryRun["judges"]): GuardMeSessionState {
  const lenient = { ...state };
  dryRuns.set(lenient, { refusesFinalAsks: false, asks: false, finalAsk: false, ignoresAsks: true, ...(judges ? { judges } : {}) });
  return lenient;
}

function withoutComputedPaths(derived: ClassifiedShellRequest): ClassifiedShellRequest {
  const { request, commandClassification } = derived;
  if (!request.command?.includes(COMPUTED_ARGUMENT)) return derived;
  const isRead = (raw: string) => !raw.includes(COMPUTED_ARGUMENT);
  return {
    ...derived,
    request: { ...request, targets: request.targets.filter(({ raw }) => isRead(raw)) },
    commandClassification: {
      ...commandClassification,
      targetPaths: commandClassification.targetPaths.filter(isRead),
      pathAccesses: commandClassification.pathAccesses.filter(({ rawPath }) => isRead(rawPath)),
    },
  };
}

const dryRuns = new WeakMap<GuardMeSessionState, DryRun>();
const MAX_EVENT_COMMAND_LENGTH = 4000;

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

  const { result, listsEnvironment, shownOutput } = await withCallFacts(async () => {
    const { refusal, asks, finalAsk } = await judgeWithoutAsking(state, ctx, event, contract, false);
    const refused = refusal ?? await refuseHiddenMarkers(event, ctx.cwd, state.homeDir, contract);
    if (refused || !asks) return refused;
    const final = finalAsk ? (await judgeWithoutAsking(state, ctx, event, contract, true)).refusal : undefined;
    return final ?? judgeToolCall(state, ctx, event, contract);
  }, { toolName: event.toolName, input: event.input, cwd: ctx.cwd });
  if (!result && listsEnvironment && event.toolCallId !== undefined) markEnvironmentListing(event.toolCallId);
  if (!result && shownOutput && event.toolCallId !== undefined) markShownOutput(event.toolCallId, shownOutput);
  return result;
}

async function judgeWithoutAsking(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  event: GuardedToolCallEvent,
  contract: GuardedToolContract,
  refusesFinalAsks: boolean,
): Promise<{ readonly refusal: ToolCallBlockResult | undefined; readonly asks: boolean; readonly finalAsk: boolean }> {
  const dryRunState = { ...state };
  const dryRun: DryRun = { refusesFinalAsks, asks: false, finalAsk: false };
  dryRuns.set(dryRunState, dryRun);
  const { input } = event;
  const refusal = await judgeToolCall(dryRunState, ctx, { ...event, input: isRecord(input) ? { ...input } : input }, contract);
  return { refusal, asks: dryRun.asks, finalAsk: dryRun.finalAsk };
}

async function refuseHiddenMarkers(event: GuardedToolCallEvent, cwd: string, homeDir: string | undefined, contract: GuardedToolContract): Promise<ToolCallBlockResult | undefined> {
  const input = isRecord(event.input) ? event.input : {};
  const parts = [input, ...(Array.isArray(input.edits) ? input.edits.filter(isRecord) : [])];
  const markers = parts.flatMap((part) => ["content", "newText", "command"].flatMap((key) => hiddenMarkersIn(readStringProperty(part, key) ?? "")));
  if (markers.length === 0) return undefined;
  const mapped = await mapToolCallToPolicyRequest(event, cwd, homeDir, contract);
  if ("error" in mapped) return undefined;
  const { action, targets } = mapped.request;
  for (const target of targets) {
    if (target.kind !== "path" || !["write", "edit"].includes(target.action ?? action)) continue;
    const text = await readSmallTextFile(target.canonicalPath ?? target.absolutePath ?? target.raw);
    const shown = text === undefined ? [] : await markersShownFor(text, cwd);
    const marker = markers.find((written) => shown.includes(written));
    if (marker) return block(`'${marker}' stands for a value that GuardMe hides in '${target.raw}', and this call would write the marker in its place. Use 'edit' on the other lines and leave the line with the marker as it is.`);
  }
  return undefined;
}

async function judgeToolCall(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  event: GuardedToolCallEvent,
  contract: GuardedToolContract,
): Promise<ToolCallBlockResult | undefined> {
  const listed = await mapToolCallToPolicyRequest(event, ctx.cwd, state.homeDir, contract);
  if ("error" in listed) {
    return block(listed.error);
  }
  const judge = ({ request, commandClassification }: typeof listed) => evaluatePolicyRequest({
    policy: state.config.config,
    request,
    commandClassification,
    warnedFingerprints: state.warnings.warnedFingerprints,
  });
  const asksWithListedFiles = listed.request.runtimeFilesListed === true && judge(listed).outcome !== "allow" && judge(listed).outcome !== "deny";
  const typed = asksWithListedFiles ? await mapShellToolCallToPolicyRequest(inToolFolder(event), ctx.cwd, state.homeDir, undefined, undefined, [], false) : listed;
  if ("error" in typed) {
    return block(typed.error);
  }
  const mapped = judge(typed).outcome === "allow" ? listed : typed;
  const decision = judge(mapped);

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
    return mapShellToolCallToPolicyRequest(inToolFolder(event), cwd, homeDir, shellDirectory);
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
  const glob = readStringProperty(event.input, "glob");
  const reads = searchedNames({ wanted: glob === undefined ? [] : [glob], skipped: [] });
  const searchRoots = contract === "grep" ? normalized.targets.map((target) => ({ raw: target.raw, includesHidden: true, reads })) : [];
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

const TOOL_FOLDER_KEYS = ["cwd", "workdir", "workingDirectory", "working_directory"] as const;

function inToolFolder(event: GuardedToolCallEvent): GuardedToolCallEvent {
  const { toolName, input } = event;
  if (toolName === "bash" || !isRecord(input)) return event;
  const folder = TOOL_FOLDER_KEYS.map((key) => readStringProperty(input, key)).find((value) => value !== undefined);
  const command = readStringProperty(input, "command");
  if (folder === undefined || command === undefined) return event;
  const escapedFolder = folder.replaceAll("'", String.raw`'\''`);
  return { toolName, input: { ...input, command: `cd '${escapedFolder}' && ${command}` } };
}

async function mapShellToolCallToPolicyRequest(
  event: GuardedToolCallEvent,
  cwd: string,
  homeDir: string | undefined,
  shellDirectory: string | undefined,
  originalCommand?: string,
  outerLinks: readonly MadeLink[] = [],
  listsRuntimeFiles = true,
): Promise<ClassifiedShellRequest | { readonly error: string }> {
  const rawCommand = readStringProperty(event.input, "command");
  if (!rawCommand) {
    return { error: `GuardMe could not evaluate ${event.toolName} as bash because input.command is missing.` };
  }
  const outerCommand = event.toolName === "bash" && originalCommand === undefined && shellDirectory === undefined;
  const literalProgram = outerCommand && startsPlainShell()
    ? resolveInitialShellProgram(rawCommand, (name, loopVariable) => resolveOuterShellScalar(name, loopVariable, cwd))
    : undefined;
  const expanded = writeOutDockerWords(hideChangedHome(expandAssignedPathVariables(expandStableShellVariables(literalProgram ?? rawCommand, process.env, cwd), process.env, cwd)), process.env);
  const enteredFolder: SegmentFolder = (words, { segmentId }) => {
    const folders = segmentFolders(words, segmentId, { cwd, ...(homeDir ? { homeDir } : {}) });
    return folders.length === 1 ? folders[0] : undefined;
  };
  const patterns: WrittenOutPatterns = outerCommand && startsPlainShell() ? await writeOutReadPatterns(expanded, cwd, homeDir, enteredFolder) : { command: expanded };
  const listed = listsRuntimeFiles && outerCommand && startsPlainShell() && !patterns.doubt ? await writeOutListedFiles(patterns.command, cwd) : undefined;
  const command = listed?.command ?? patterns.command;
  const original = originalCommand ?? rawCommand;
  const place = { cwd, ...(homeDir ? { homeDir } : {}), ...(shellDirectory ? { baseDirectory: shellDirectory } : {}) };
  const known = await withoutOwnSignal(withoutSecretPrint(classifyShellWithProvenance(command, literalProgram ?? original, original, listed !== undefined), rawCommand), command, true, place, outerCommand);
  noteShownOutput(shownOutput(command, place) ?? shownOutput(original, place));
  const named = await shellCommandTargets(known, cwd, homeDir, shellDirectory, outerLinks);
  const onlyNamed = [...(patterns.onlyNamedLikeSecrets ?? []), ...(listed?.onlyNamedLikeSecrets ?? [])];
  const targets = "error" in named || (!listed && onlyNamed.length === 0) ? named : await withOtherListedFiles(named, { ...listed, onlyNamedLikeSecrets: onlyNamed }, place);
  if ("error" in targets) {
    return {
      request: { toolName: event.toolName, action: known.primaryAction, cwd, command, ...shellProvenance(known, command, original), targets: [], riskHint: "hard-denied" },
      commandClassification: unresolvedShellPath(known, targets.error),
    };
  }
  const classified = withDoubt(known, patterns.doubt ?? targets.doubt);
  const provenance = shellProvenance(classified, command, original);
  const trackedPaths = await trackedRemovalTargets(classified, cwd, targets.targets);
  const tmpDir = expandStableShellVariables("$TMPDIR", process.env, cwd);
  const [nativeExecutables, scratchRoots] = await Promise.all([nativeExecutableTokens(command, cwd, tmpDir), sessionScratchRoots(tmpDir)]);
  return {
    request: {
      toolName: event.toolName,
      action: classified.primaryAction,
      cwd,
      command,
      ...provenance,
      riskHint: classified.risk,
      ...shellRequestTargets(targets),
      ...shellRequestContext({ trackedPaths, nativeExecutables, scratchRoots, shellDirectory, runtimeFilesListed: listed !== undefined }),
    },
    commandClassification: classified,
  };
}

function shellRequestTargets(targets: ShellCommandTargets) {
  return {
    targets: targets.targets,
    shellArguments: targets.shellArguments,
    ...(targets.reached.length > 0 ? { reached: targets.reached } : {}),
    ...(targets.partialTrees.length > 0 ? { partialTrees: targets.partialTrees } : {}),
    ...(targets.links.length > 0 ? { links: targets.links } : {}),
  };
}

function shellRequestContext({ trackedPaths, nativeExecutables, scratchRoots, shellDirectory, runtimeFilesListed }: {
  trackedPaths: NonNullable<PolicyRequest["trackedPaths"]>;
  nativeExecutables: NonNullable<PolicyRequest["nativeExecutables"]>;
  scratchRoots: NonNullable<PolicyRequest["scratchRoots"]>;
  shellDirectory: string | undefined;
  runtimeFilesListed: boolean;
}) {
  return {
    ...(trackedPaths.length > 0 ? { trackedPaths } : {}),
    ...(nativeExecutables.length > 0 ? { nativeExecutables } : {}),
    ...(scratchRoots.length > 0 ? { scratchRoots } : {}),
    ...(shellDirectory ? { shellDirectory } : {}),
    ...(runtimeFilesListed ? { runtimeFilesListed: true as const } : {}),
  };
}

function startsPlainShell(): boolean {
  return !process.env.BASH_ENV && !process.env.ENV && !process.env.BASHOPTS;
}

async function withOtherListedFiles(targets: ShellCommandTargets, { onlyNamedLikeSecrets, searched = [] }: Omit<WrittenOutCommand, "command">, { cwd, homeDir, baseDirectory }: NormalizePolicyPathOptions): Promise<ShellCommandTargets | { readonly error: string }> {
  const others = await normalizeTargets([...onlyNamedLikeSecrets, ...searched], cwd, homeDir, true, baseDirectory);
  if ("error" in others) return { ...targets, doubt: others.error };
  const isSearched = new Set(searched);
  return { ...targets, reached: [...targets.reached, ...others.targets.map((target) => ({ ...target, action: "read" as const, bulk: true as const, ...(isSearched.has(target.raw) ? { byPlace: true as const } : {}) }))] };
}

function shownOutput(command: string, place: NormalizePolicyPathOptions): ShownOutput | undefined {
  const source = shownOutputSource(command);
  if (source === undefined) return undefined;
  const bare = bareOutput(command, place);
  return { source, bare: bare ? [bare] : [] };
}

function withoutSecretPrint(classified: ReturnType<typeof classifyShellCommand>, command: string, tracedBy?: string): ReturnType<typeof classifyShellCommand> {
  if (classified.hardDenied) return classified;
  const print = printedSecretVariable(command, process.env, tracedBy);
  if (!print) return classified;
  const { review: _review, ...base } = classified;
  return { ...base, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, requiresUserDecision: false, credentialAccess: true,
    reason: secretPrintReason(print), matchedPatterns: ["secret-env-print"] };
}

async function withoutOwnSignal(classified: ReturnType<typeof classifyShellCommand>, command: string, runsUnderPi: boolean, place: NormalizePolicyPathOptions, startsCode = false): Promise<ReturnType<typeof classifyShellCommand>> {
  if (classified.hardDenied) return classified;
  const signal = await ownSignalReason(command, runsUnderPi, place) ?? await codeInputSignalReason(command, startsCode);
  const reason = signal ?? await typedIntoPiReason(command);
  if (!reason) return classified;
  const { review: _review, ...base } = classified;
  return { ...base, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, requiresUserDecision: false, reason, matchedPatterns: [signal ? "own-process-signal" : "typed-into-pi"] };
}

function withDoubt(classified: ReturnType<typeof classifyShellCommand>, reason: string | undefined): ReturnType<typeof classifyShellCommand> {
  if (reason === undefined || classified.hardDenied || classified.review) return classified;
  return { ...classified, review: { mode: "once", reason } };
}

function unresolvedShellPath(classified: ReturnType<typeof classifyShellCommand>, reason: string): ReturnType<typeof classifyShellCommand> {
  if (classified.inspectionError === "limit") return classified;
  return { ...classified, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, requiresUserDecision: false, reason, matchedPatterns: ["unresolved-shell-path"] };
}

function resolveOuterShellScalar(name: string, loopVariable: boolean, cwd: string): string | undefined {
  const reference = `$${name}`;
  const stable = expandStableShellVariables(reference, process.env, cwd);
  if (stable !== reference) return stable;
  return loopVariable && !Object.hasOwn(process.env, name) ? "" : undefined;
}

function classifyShellWithProvenance(command: string, original: string, submittedCommand = original, runtimeFilesListed = false): ReturnType<typeof classifyShellCommand> {
  const classified = classifyShellCommand(command);
  if (classified.inspectionError === "limit") return classified;
  const originalClassification = command === original ? classified : classifyShellCommand(original);
  const submitted = submittedCommand === original ? originalClassification : classifyShellCommand(submittedCommand);
  if ([classified, originalClassification, submitted].some(({ listsEnvironment }) => listsEnvironment)) noteEnvironmentListing();
  const exhausted = [originalClassification, submitted].find(({ inspectionError }) => inspectionError === "limit");
  if (exhausted) {
    return { ...classified, inspectionError: "limit", kind: "hard-denied", risk: "hard-denied", hardDenied: true,
      dangerous: true, requiresUserDecision: false, reason: exhausted.reason, review: undefined };
  }
  if (command === original || classified.hardDenied) return classified;
  if (originalClassification.inspectionError === "syntax") return { ...originalClassification, rawCommand: command };
  const { review, inspectionError } = originalClassification;
  return review && inspectionError === undefined && !(runtimeFilesListed && review.reason === RUNTIME_CHILD_REVIEW) ? { ...classified, review } : classified;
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
    afterReview: true,
  };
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
  if (!command || originalCommand || !startsPlainShell()) return undefined;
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
  judged: PolicyDecision,
): Promise<ToolCallBlockResult | undefined> {
  const decision = askNowAfterAnApproval(state, judged);
  const dryRun = dryRuns.get(state);
  const asks = decision.outcome === "coach" || decision.outcome === "needs-user-decision";
  if (asks && dryRun?.ignoresAsks) return undefined;
  if (decision.outcome === "deny" && passesInStartedCode(decision, dryRun?.judges, request)) return undefined;
  const finalForAgent = asks && usesAgentApprovalMode(state) && !isAgentAutomaticApprovalEligible(decision);
  if (dryRun && asks && !(finalForAgent && dryRun.refusesFinalAsks)) {
    dryRun.asks = true;
    dryRun.finalAsk ||= finalForAgent;
    if (!finalForAgent) noteAgentAsk({ request, decision });
    return undefined;
  }
  await persistCoachingWarningIfNeeded(state, request, decision);
  if (decision.outcome === "coach" || decision.outcome === "deny") {
    refreshGuardMeStatus(ctx);
  }
  if (finalForAgent) return finalAgentBlock(request, decision);
  if (decision.outcome === "needs-user-decision") return handleApprovalDecision(state, ctx, request, decision);
  return await agentPolicyBlock(state, request, decision) ?? policyDecisionToToolBlock(request, decision);
}

function finalAgentBlock(request: PolicyRequest, decision: PolicyDecision): ToolCallBlockResult {
  const alternative = agentModeAlternative(decision);
  recordDecisionGuidance(request, decision, alternative);
  return block(formatAgentModeBlockReason(request, decision, AGENT_FINAL_REASON, alternative));
}

async function agentPolicyBlock(
  state: GuardMeSessionState,
  request: PolicyRequest,
  decision: PolicyDecision,
): Promise<ToolCallBlockResult | undefined> {
  if (decision.outcome === "coach" && usesAgentApprovalMode(state)) {
    const parts = await blockWithEveryPart(state, { request, decision });
    const alternative = agentModeAlternative(decision);
    recordDecisionGuidance(request, decision, `${alternative} ${AGENT_APPROVAL_NEXT_STEP}`);
    return block(formatAgentModeBlockReason(request, decision, `GuardMe coaching: ${alternative}`, AGENT_APPROVAL_NEXT_STEP) + parts);
  }
  if (decision.outcome === "deny" && usesAgentApprovalMode(state)) {
    const alternative = agentModeAlternative(decision);
    recordDecisionGuidance(request, decision, alternative);
    return block(`${decision.reason}\n\n${AGENT_FINAL_REASON}\nNext step: ${alternative}`);
  }
  return undefined;
}

async function handleApprovalDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  decision: Extract<PolicyDecision, { readonly outcome: "needs-user-decision" }>,
): Promise<ToolCallBlockResult | undefined> {
  const agentApproval = await resolveAgentModeApproval(state, request, decision);
  if (agentApproval === "allowed") {
    refreshGuardMeStatus(ctx);
    return undefined;
  }
  if (agentApproval === "blocked") {
    const parts = await blockWithEveryPart(state, { request, decision });
    recordDecisionGuidance(request, decision, AGENT_APPROVAL_NEXT_STEP);
    return block(formatAgentModeBlockReason(request, decision, AGENT_APPROVAL_BLOCK_REASON, AGENT_APPROVAL_NEXT_STEP) + parts);
  }

  const review = isInspectionReview(decision);
  const rule: ApprovalRule = review
    ? { pattern: "", covers: "this call only", exact: true, scopes: ["once"] }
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
    return block("GuardMe did not receive one-call consent for this call.");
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
    notePersonApproval();
    return undefined;
  }
  const reason = `GuardMe denied this action by user decision: ${approval.decision}.`;
  recordDecisionGuidance(request, decision, reason);
  return block(reason);
}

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
  request: PolicyRequest,
  decision: Extract<PolicyDecision, { readonly outcome: "needs-user-decision" }>,
): Promise<AgentModeApprovalResolution> {
  if (!usesAgentApprovalMode(state)) {
    return "not-applicable";
  }
  if (!isAgentAutomaticApprovalEligible(decision)) {
    return "blocked";
  }

  const open = openApprovalParts([{ request, decision }]);
  if (open.length > 0 && !releaseAgentParts(open)) {
    return "blocked";
  }
  if (!(await appendAutomaticApprovalDecisionRecord(state, decision.fingerprint, open.length > 0 ? undefined : AGENT_SESSION_ALLOW_AUDIT_REASON))) {
    return "blocked";
  }

  if (isCommandDefaultDenyDecision(decision)) {
    for (const { fingerprint, lastsForSession } of open) if (lastsForSession) recordSessionAgentAllow(fingerprint);
  }

  return "allowed";
}

async function blockWithEveryPart(state: GuardMeSessionState, ask: AgentAsk): Promise<string> {
  for (const { request, decision } of otherAgentAsks(ask)) await persistCoachingWarningIfNeeded(state, request, decision);
  return blockAgentCall(ask);
}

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
    const directory = snippet.path ? dirname(resolvePath(request.cwd, snippet.path)) : request.cwd;
    const shellFacts = inspection.commands.some(({ context }) => context === "shell-script" || context === "heredoc-shell")
      ? analyzeScriptShellFacts(snippet.content, directory)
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
  const written = await noteWrites(new Map(), request, request.command ?? "", state.homeDir);
  const blockResult = await inspectScriptsOfCommand(state, ctx, request, written);
  if (blockResult || !request.command) {
    return blockResult;
  }
  for (const { carried, fromVariable } of await carriedCommandRequests(request, state.homeDir)) {
    const carriedBlock = await inspectScriptsOfCommand(fromVariable ? refusalsOnly(state, dryRuns.get(state)?.judges) : state, ctx, carried, written);
    if (carriedBlock) {
      return carriedBlock;
    }
  }
  return undefined;
}

type WrittenFiles = Map<string, string | undefined>;

async function noteWrites(files: WrittenFiles, request: PolicyRequest, command: string, homeDir: string | undefined, targets: readonly PolicyTarget[] = request.targets): Promise<WrittenFiles> {
  const words = extractCommandWords(command);
  const options = { cwd: request.cwd, ...(homeDir ? { homeDir } : {}), ...(request.shellDirectory ? { baseDirectory: request.shellDirectory } : {}) };
  const note = async (path: string, text = "", fetched = false) => {
    const file = await fileIdentity(path);
    files.set(file, fetched ? undefined : [files.get(file), text].filter(Boolean).join("\n"));
  };
  const { writes, seen } = fileWrites(command, words.segments);
  for (const { segmentId, rawPath, text, fetched } of writes) {
    for (const folder of segmentFolders(words, segmentId, options)) await note(resolvePath(folder, expandHomePrefix(rawPath)), text, fetched);
  }
  for (const target of targets) {
    if (target.kind === "path" && target.absolutePath && changesContent(target.action) && !seen.has(target.raw)) await note(target.absolutePath);
  }
  return files;
}

async function fileIdentity(path: string): Promise<string> {
  try {
    return join(await realpath(dirname(path)), basename(path));
  } catch {
    return path;
  }
}

const CODE_FINDERS = [detectLocalScriptExecutions, detectInterpreterScriptExecutions, detectInlineInterpreterPrograms, detectPackageScriptExecutions, detectSedScriptFiles, detectAwkProgramFiles];
const opensCode = (command: string): boolean => CODE_FINDERS.some((find) => find(command).length > 0);

async function carriedCommandRequests(request: PolicyRequest, homeDir: string | undefined): Promise<readonly { readonly carried: PolicyRequest; readonly fromVariable: boolean }[]> {
  const command = request.command ?? "";
  const words = extractCommandWords(command);
  const carried = carriedCommandsOf(words).filter(({ text, fromVariable }) => !fromVariable || opensCode(text));
  if (carried.length === 0) return [];
  const options = { cwd: request.cwd, ...(homeDir ? { homeDir } : {}), ...(request.shellDirectory ? { baseDirectory: request.shellDirectory } : {}) };
  const requests: { readonly carried: PolicyRequest; readonly fromVariable: boolean }[] = [];
  const seen = new Set<string>();
  for (const { text, segmentId, fromVariable = false } of carried) {
    const isOneFolder = foldersOfCode(request, words, segmentId, homeDir).length === 1;
    for (const folder of segmentFolders(words, segmentId, options)) {
      if (seen.has(`${folder}\0${text}`)) continue;
      seen.add(`${folder}\0${text}`);
      const mapped = await mapShellToolCallToPolicyRequest({ toolName: "bash", input: { command: text } }, request.cwd, homeDir, folder, request.originalCommand ?? command, request.links ?? []);
      if (!("request" in mapped)) continue;
      const carried = afterBuild({ ...mapped.request, toolName: request.toolName }, words, segmentId);
      requests.push({ carried: isOneFolder ? carried : inUnknownFolder(carried), fromVariable });
    }
  }
  return requests;
}

async function inspectScriptsOfCommand(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  written: WrittenFiles,
): Promise<ToolCallBlockResult | undefined> {
  if (!request.command) {
    return undefined;
  }

  const { command } = request;
  const approvedSegments = new Set<string>();
  const call = new Set<string>();
  for (const [path, text] of written) codeOf(call).written.set(path, text);
  const programs: string[] = [];
  for (const program of request.nativeExecutables ?? []) if (!written.has(await fileIdentity(codeFilePath(request, program)))) programs.push(program);
  for (const { placed, script } of detectLocalScriptExecutions(command, programs).flatMap((found) => whereScriptStarts(request, command, found, state.homeDir))) {
    const blockResult = await inspectLocalScriptBeforeExecution(state, ctx, placed, script, scriptsStartedFrom(call, false), approvedSegments);
    if (blockResult) {
      return blockResult;
    }
  }

  return inspectCodeOfCommand(state, ctx, request, command, call);
}

async function inspectCodeOfCommand(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  command: string,
  visited: Set<string>,
  nested = false,
): Promise<ToolCallBlockResult | undefined> {
  const words = extractCommandWords(command);
  const startedIn = (from: PolicyRequest, segmentId: number): PolicyRequest => ({ ...from, codeFolders: foldersOfCode(request, words, segmentId, state.homeDir) });
  for (const { placed, script } of detectInterpreterScriptExecutions(command).flatMap((found) => whereScriptStarts(request, command, found, state.homeDir))) {
    const blockResult = await inspectInterpreterScriptBeforeExecution(state, ctx, startedIn(placed, script.segmentId), script, visited, nested);
    if (blockResult) {
      return blockResult;
    }
  }

  const piBlock = await inspectPiCalls(state, ctx, request, command, visited, nested);
  if (piBlock) {
    return piBlock;
  }

  const inlineBlock = await inspectInlinePrograms(state, ctx, request, command, { visited, nested, startedIn });
  if (inlineBlock) return inlineBlock;
  const heredocBlock = await inspectHeredocControlPaths(state, ctx, request, command);
  if (heredocBlock) return heredocBlock;
  return inspectAdditionalScriptFiles(state, ctx, request, command, visited, nested);
}

async function inspectInlinePrograms(
  state: GuardMeSessionState, ctx: GuardedToolCallContext, request: PolicyRequest, command: string,
  { visited, nested, startedIn }: { visited: Set<string>; nested: boolean; startedIn: (from: PolicyRequest, segmentId: number) => PolicyRequest },
): Promise<ToolCallBlockResult | undefined> {
  for (const { segmentId, code, invocation, language } of detectInlineInterpreterPrograms(command)) {
    if (nested && !firstVisit(visited, `inline\0${request.shellDirectory ?? ""}\0${language}\0${code}`)) continue;
    const script: LocalScriptExecution = { segmentId, rawPath: INLINE_CODE_LABEL, invocation, shellHint: false, via: "direct" };
    const analysis = await withOwnSignals(analyzeInterpreterScript(code, language, INLINE_CODE_LABEL), code, language, !nested);
    const blockResult = await evaluateInterpreterAnalysis(refusalsOnly(state, "inline code"), ctx, startedIn(request, segmentId), script, analysis, scriptsStartedFrom(visited, nested));
    if (blockResult) {
      return blockResult;
    }
  }

  return undefined;
}

async function inspectHeredocControlPaths(state: GuardMeSessionState, ctx: GuardedToolCallContext, request: PolicyRequest, command: string): Promise<ToolCallBlockResult | undefined> {
  for (const { segmentId, code, invocation, language } of detectHeredocPrograms(command)) {
    const script: LocalScriptExecution = { segmentId, rawPath: INLINE_CODE_LABEL, invocation, shellHint: false, via: "direct" };
    const { pathAccesses } = analyzeInterpreterScript(code, language, INLINE_CODE_LABEL);
    for (const access of pathAccesses.filter(({ path, action }) => isControlPath(path, action))) {
      const accessBlock = await evaluateInterpreterPathAccess(state, ctx, request, script, access);
      if (accessBlock) {
        return accessBlock;
      }
    }
  }

  return undefined;
}

async function inspectAdditionalScriptFiles(state: GuardMeSessionState, ctx: GuardedToolCallContext, request: PolicyRequest, command: string, visited: Set<string>, nested: boolean): Promise<ToolCallBlockResult | undefined> {
  for (const { placed, script } of detectSedScriptFiles(command).flatMap((found) => whereScriptStarts(request, command, found, state.homeDir))) {
    const blockResult = await inspectSedScriptFile(state, ctx, placed, script, visited, nested);
    if (blockResult) {
      return blockResult;
    }
  }

  for (const { placed, script } of detectAwkProgramFiles(command).flatMap((found) => whereScriptStarts(request, command, found, state.homeDir))) {
    const blockResult = await inspectAwkProgramFile(state, ctx, placed, script, new Set(), visited, nested);
    if (blockResult) {
      return blockResult;
    }
  }

  for (const { placed, script } of detectPackageScriptExecutions(command).flatMap((found) => whereScriptStarts(request, command, found, state.homeDir, found.rawPath === "package.json"))) {
    if (nested && (script.packageManager === "node" || !firstVisit(visited, `package\0${placed.shellDirectory ?? ""}\0${script.invocation}`))) continue;
    const blockResult = await inspectPackageScriptBeforeExecution(nested ? refusalsOnly(state, "started file") : state, ctx, placed, script, new Set());
    if (blockResult) {
      return blockResult;
    }
  }

  return undefined;
}

async function inspectPiCalls(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  command: string,
  visited: Set<string>,
  nested: boolean,
): Promise<ToolCallBlockResult | undefined> {
  const judged = refusalsOnly(state, undefined);
  for (const { placed, script } of piExtensions(command).flatMap((found) => whereScriptStarts(request, command, found, state.homeDir))) {
    for (const rawPath of await extensionFiles(script.rawPath, codeFilePath(placed, script.rawPath))) {
      const isMissing = !(await isRegularFile(codeFilePath(placed, rawPath)));
      const blockResult = await inspectInterpreterScriptBeforeExecution(judged, ctx, placed, { ...script, rawPath }, visited, nested || isMissing);
      if (blockResult) {
        return blockResult;
      }
    }
  }
  return undefined;
}

const MAX_NESTED_CODE_FILES = 500;
interface InspectedCode {
  readonly keys: Set<string>;
  readonly written: WrittenFiles;
  nestedFiles: number;
}

const inspectedCode = new WeakMap<Set<string>, InspectedCode>();

function codeOf(visited: Set<string>): InspectedCode {
  const known = inspectedCode.get(visited);
  if (known) return known;
  const fresh = { keys: new Set<string>(), written: new Map<string, string | undefined>(), nestedFiles: 0 };
  inspectedCode.set(visited, fresh);
  return fresh;
}

function scriptsStartedFrom(visited: Set<string>, nested: boolean): Set<string> {
  if (nested) return visited;
  const own = new Set<string>();
  inspectedCode.set(own, codeOf(visited));
  return own;
}

function firstVisit(visited: Set<string>, key: string): boolean {
  const { keys } = codeOf(visited);
  if (keys.has(key)) return false;
  keys.add(key);
  return true;
}

function codeFilePath(request: PolicyRequest, rawPath: string): string {
  return resolvePath(request.shellDirectory ?? request.cwd, expandHomePrefix(rawPath));
}

function codeFileKey(request: PolicyRequest, rawPath: string): string {
  return `file\0${codeFilePath(request, rawPath)}`;
}

async function isPassedOver(request: PolicyRequest, script: LocalScriptExecution, visited: Set<string>, nested: boolean): Promise<boolean> {
  const key = codeFileKey(request, script.rawPath);
  const code = codeOf(visited);
  if (!nested) {
    firstVisit(visited, key);
    return false;
  }
  const path = codeFilePath(request, script.rawPath);
  const isThere = Boolean(code.written.get(await fileIdentity(path))) || (await isRegularFile(path));
  if (/[$`]/u.test(script.rawPath) || !isThere || !firstVisit(visited, key)) return true;
  code.nestedFiles += 1;
  return code.nestedFiles > MAX_NESTED_CODE_FILES;
}

function whereScriptStarts<Script extends { readonly segmentId: number; readonly rawPath: string }>(
  request: PolicyRequest,
  command: string,
  script: Script,
  homeDir: string | undefined,
  upward = false,
): readonly { readonly placed: PolicyRequest; readonly script: Script }[] {
  const options = { cwd: request.cwd, ...(homeDir ? { homeDir } : {}), ...(request.shellDirectory ? { baseDirectory: request.shellDirectory } : {}) };
  const words = extractCommandWords(command);
  const placed = afterBuild(request, words, script.segmentId);
  const starts = scriptStartFolders(words, script.segmentId, script.rawPath, options, upward);
  const started = starts.length > 1 ? inUnknownFolder(placed) : placed;
  return starts.map((shellDirectory) => ({ placed: shellDirectory ? { ...started, shellDirectory } : started, script }));
}

function realFolder(folder: string): string {
  try {
    return realpathSync.native(folder);
  } catch {
    return resolvePath(folder);
  }
}

const inUnknownFolder = (request: PolicyRequest): PolicyRequest => ({ ...request, codeFolders: [] });

function foldersOfCode(request: PolicyRequest, words: CommandWords, segmentId: number, homeDir: string | undefined): readonly string[] {
  if (request.codeFolders?.length === 0) return [];
  const baseDirectory = request.shellDirectory ?? request.cwd;
  const folders = segmentFolders(words, segmentId, { cwd: request.cwd, baseDirectory, ...(homeDir ? { homeDir } : {}) });
  return folders.some((folder) => /[$`*?[{]/u.test(relativePath(baseDirectory, folder))) ? [] : [...new Set(folders.map(realFolder))];
}

function startsWhereTheCallDoes(request: PolicyRequest, words: CommandWords, segmentId: number, homeDir: string | undefined): boolean {
  const folders = foldersOfCode(request, words, segmentId, homeDir);
  return folders.length === 1 && folders[0] === realFolder(request.shellDirectory ?? request.cwd);
}

function afterBuild(request: PolicyRequest, words: CommandWords, segmentId?: number): PolicyRequest {
  return !request.passesUnreadCode && buildsBefore(words, segmentId) ? { ...request, passesUnreadCode: true } : request;
}

async function inspectLocalScriptBeforeExecution(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  visitedScripts: Set<string> = new Set(),
  approvedSegments: Set<string> = new Set(),
): Promise<ToolCallBlockResult | undefined> {
  const read = await readScriptForInspection(state, ctx, request, script, visitedScripts);
  if ("block" in read) {
    return read.block;
  }
  if ("skip" in read) {
    return undefined;
  }
  const visitKey = `${read.path}\0${request.shellDirectory ?? ""}`;
  if (visitedScripts.has(visitKey)) {
    return undefined;
  }
  if (visitedScripts.size >= MAX_NESTED_SCRIPTS) {
    return uninspectableScriptBlock(state, ctx, request, script, script.rawPath, `Script '${script.rawPath}' is nested more than ${MAX_NESTED_SCRIPTS} scripts deep to inspect.`);
  }
  visitedScripts.add(visitKey);
  for (const content of read.contents) {
    const blockResult = await inspectLocalScriptContent(state, ctx, request, script, { ...read, content }, visitedScripts, approvedSegments);
    if (blockResult) {
      return blockResult;
    }
  }
  return undefined;
}

async function inspectLocalScriptContent(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  read: { readonly path: string; readonly content: string; readonly own: boolean },
  visitedScripts: Set<string>,
  approvedSegments: Set<string>,
): Promise<ToolCallBlockResult | undefined> {
  const language = script.via === "direct" ? interpreterScriptLanguage(read.path, read.content) : undefined;
  if (language) {
    firstVisit(visitedScripts, codeFileKey(request, script.rawPath));
    const analysis = await withOwnSignals(analyzeInterpreterScript(read.content, language, script.rawPath), read.content, language, visitedScripts.size === 1);
    return evaluateInterpreterAnalysis(state, ctx, request, script, analysis, visitedScripts);
  }
  const tracedBy = scriptTracing(script.invocation, read.content);
  if (read.own && isShellScript(read.path, read.content, script.shellHint)) {
    return evaluateShellScriptAsCommand(state, ctx, request, script, read, { visitedScripts, approvedSegments, tracedBy });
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
    ...(tracedBy ? { tracedBy } : {}),
  });
}

async function evaluateShellScriptAsCommand(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  read: { readonly path: string; readonly content: string },
  { visitedScripts, approvedSegments, tracedBy }: { visitedScripts: Set<string>; approvedSegments: Set<string>; tracedBy: string | undefined },
): Promise<ToolCallBlockResult | undefined> {
  const shellFacts = analyzeScriptShellFacts(read.content, dirname(read.path));
  const original = read.content.replace(/^#![^\n]*/u, "");
  const text = resolveScriptDirnameZero(original, dirname(read.path))
    .split("\n")
    .map((line, index) => substituteResolvedVariables(line, index + 1, shellFacts.variables))
    .join("\n");
  if (text.trim() === "") {
    return undefined;
  }
  const plain = await mapShellToolCallToPolicyRequest({ toolName: request.toolName, input: { command: text } }, request.cwd, state.homeDir, request.shellDirectory, original, request.links);
  if ("error" in plain) {
    return uninspectableScriptBlock(state, ctx, request, script, script.rawPath, plain.error);
  }
  const traced = tracedBy ? withoutSecretPrint(plain.commandClassification, text, tracedBy) : plain.commandClassification;
  const mapped = traced === plain.commandClassification ? plain : { request: { ...plain.request, riskHint: traced.risk }, commandClassification: traced };
  await noteWrites(codeOf(visitedScripts).written, request, mapped.request.command ?? text, state.homeDir, mapped.request.targets);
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
    const startedBlock = await inspectScriptsStartedBy(state, ctx, request, text, visitedScripts, approvedSegments);
    if (startedBlock) {
      return startedBlock;
    }
  }
  const handled = await handleEvaluatedDecision(state, ctx, mapped, decision, {
    entries: approvedSegments,
    wholeScript: { path: read.path, invocation: script.invocation },
  });
  return handled ? block(`GuardMe blocked local script ${script.rawPath} before execution.\n\n${handled.reason}`) : undefined;
}

const MAX_NESTED_SCRIPTS = 16;

type ScriptReadResult =
  | { readonly contents: readonly string[]; readonly path: string; readonly own: boolean }
  | { readonly block: ToolCallBlockResult }
  | { readonly skip: true };

async function readScriptForInspection(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  visited: Set<string>,
  passesUnread = false,
): Promise<ScriptReadResult> {
  const normalized = await normalizeTargets([script.rawPath], request.cwd, state.homeDir, true, request.shellDirectory);
  if ("error" in normalized) {
    return blockOrSkip(await uninspectableScriptBlock(state, ctx, request, script, script.rawPath, normalized.error));
  }
  const scriptTarget = normalized.targets[0];
  if (!scriptTarget) {
    return { skip: true };
  }
  if (script.rawPath.startsWith("$") && scriptTarget.isInsideProject === false && !scriptTarget.exists) {
    return blockOrSkip(await uninspectableScriptBlock(state, ctx, request, script, script.rawPath, `GuardMe cannot tell which script '${redactSensitiveText(script.rawPath)}' names.`));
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

  return readCheckedScript(state, ctx, request, script, scriptTarget, visited, passesUnread);
}

async function readCheckedScript(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  scriptTarget: PathTarget,
  visited: Set<string>,
  passesUnread: boolean,
): Promise<ScriptReadResult> {
  const files = codeOf(visited).written;
  const file = await fileIdentity(codeFilePath(request, script.rawPath));
  const written = files.get(file);
  const content = await readInspectableScriptContent(scriptTarget, script);
  if ("error" in content && written === undefined) {
    const { shellDirectory, ...inProject } = request;
    if (shellDirectory && !files.has(file) && (await isRegularFile(codeFilePath(inProject, script.rawPath)))) {
      return readScriptForInspection(state, ctx, inProject, script, visited, passesUnread);
    }
    if ((passesUnread || request.passesUnreadCode) && !files.has(file)) {
      return { skip: true };
    }
    const reason = files.has(file) ? `This call downloads '${redactSensitiveText(script.rawPath)}' and then runs it, so GuardMe cannot inspect what will run. Download the file in one call and run it in the next.` : content.error;
    return blockOrSkip(await uninspectableScriptBlock(state, ctx, request, script, scriptTarget.raw, reason));
  }
  const path = scriptTarget.canonicalPath ?? scriptTarget.absolutePath ?? script.rawPath;
  const own = scriptTarget.isInsideProject === true || (request.scratchRoots ?? []).some((root) => isPathInside(root, path));
  return { contents: [...(written ? [written] : []), ...("error" in content ? [] : [content.content])], path, own };
}

function blockOrSkip(result: ToolCallBlockResult | undefined): ScriptReadResult {
  return result ? { block: result } : { skip: true };
}

async function uninspectableScriptBlock(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  path: string,
  reason: string,
): Promise<ToolCallBlockResult | undefined> {
  if (dryRuns.get(state)?.judges) return undefined;
  const synthetic: PolicyRequest = { ...localScriptUninspectableRequest(request, script, path, reason), reviewMode: "once" };
  const decision = evaluatePolicyRequest({
    policy: state.config.config,
    request: synthetic,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  return handlePolicyDecision(state, ctx, synthetic, decision);
}

async function inspectSedScriptFile(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  visited: Set<string>,
  nested: boolean,
): Promise<ToolCallBlockResult | undefined> {
  if (await isPassedOver(request, script, visited, nested)) {
    return undefined;
  }
  const read = await readScriptForInspection(state, ctx, request, script, visited, true);
  if ("block" in read) {
    return read.block;
  }
  if ("skip" in read) {
    return undefined;
  }
  const content = read.contents.join("\n");
  const lines = content.split("\n");
  const lineOf = (text: string) => Math.max(1, lines.findIndex((line) => line.includes(text)) + 1);
  const previewOf = (line: number) => (lines[line - 1] ?? "").trim().slice(0, 160);
  const effects = readSedScript(content);
  const access = (path: string, action: "read" | "write") => ({ path, action, line: lineOf(path), preview: previewOf(lineOf(path)) });
  return evaluateInterpreterAnalysis(state, ctx, request, script, {
    findings: [],
    commands: effects.commands.map((command) => extractedCommand(command, lineOf(command), script.rawPath)),
    pathAccesses: [...effects.writes.map((path) => access(path, "write")), ...effects.reads.map((path) => access(path, "read"))],
    relativeAccesses: [],
  }, scriptsStartedFrom(visited, nested));
}

const MAX_AWK_INCLUDES = 16;

async function inspectAwkProgramFile(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  included: Set<string>,
  visited: Set<string>,
  nested: boolean,
): Promise<ToolCallBlockResult | undefined> {
  if (await isPassedOver(request, script, visited, nested)) {
    return undefined;
  }
  const read = await readScriptForInspection(state, ctx, request, script, visited, true);
  if ("block" in read) {
    return read.block;
  }
  if ("skip" in read || included.has(read.path)) {
    return undefined;
  }
  included.add(read.path);
  const content = read.contents.join("\n");
  const lines = content.split("\n");
  const lineOf = (text: string) => Math.max(1, lines.findIndex((line) => line.includes(text)) + 1);
  const previewOf = (line: number) => (lines[line - 1] ?? "").trim().slice(0, 160);
  const effects = readAwkProgram(content);
  const environment = lines.findIndex((line) => /\bENVIRON\b/u.test(line)) + 1;
  const tooDeep = effects.includes.length > 0 && included.size >= MAX_AWK_INCLUDES;
  const blockResult = await evaluateInterpreterAnalysis(state, ctx, request, script, {
    findings: [
      ...(environment > 0 ? [{ severity: "hard" as const, reason: "This awk program reads the process environment ('ENVIRON'), which may contain secrets", line: environment, preview: previewOf(environment), marker: "awk-environment" }] : []),
    ],
    commands: effects.commands.map((command) => extractedCommand(command, lineOf(command), script.rawPath)),
    pathAccesses: [
      ...effects.writes.map((path) => ({ path, action: "write" as const, line: lineOf(path), preview: previewOf(lineOf(path)) })),
      ...effects.reads.map((path) => ({ path, action: "read" as const, line: lineOf(path), preview: previewOf(lineOf(path)) })),
    ],
    relativeAccesses: [],
  }, scriptsStartedFrom(visited, nested));
  if (blockResult || tooDeep) {
    return blockResult;
  }
  for (const rawPath of effects.includes) {
    const includedBlock = await inspectAwkProgramFile(state, ctx, request, { ...script, rawPath }, included, visited, nested);
    if (includedBlock) {
      return includedBlock;
    }
  }
  return undefined;
}

const INLINE_CODE_LABEL = "inline code";
const MAX_GLOB_SCRIPT_FILES = 500;
const SCRIPT_GLOB_CHARACTERS = /[*?[{]/u;

async function inspectInterpreterScriptBeforeExecution(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  execution: InterpreterScriptExecution,
  visited: Set<string>,
  nested: boolean,
): Promise<ToolCallBlockResult | undefined> {
  if (!SCRIPT_GLOB_CHARACTERS.test(execution.rawPath)) {
    return inspectInterpreterScriptFile(state, ctx, request, execution, visited, nested);
  }
  const matches = await expandGlob(execution.rawPath, request.shellDirectory ?? request.cwd, MAX_GLOB_SCRIPT_FILES);
  if (matches.length > MAX_GLOB_SCRIPT_FILES && nested) {
    return undefined;
  }
  if (matches.length > MAX_GLOB_SCRIPT_FILES) {
    const script: LocalScriptExecution = { segmentId: execution.segmentId, rawPath: execution.rawPath, invocation: execution.invocation, shellHint: false, via: "direct" };
    return uninspectableScriptBlock(state, ctx, request, script, execution.rawPath, `Script glob '${execution.rawPath}' matches more than ${MAX_GLOB_SCRIPT_FILES} files to inspect.`);
  }
  for (const rawPath of matches) {
    const blockResult = await inspectInterpreterScriptFile(state, ctx, request, { ...execution, rawPath }, visited, nested);
    if (blockResult) {
      return blockResult;
    }
  }
  return undefined;
}

async function inspectInterpreterScriptFile(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  execution: InterpreterScriptExecution,
  visited: Set<string>,
  nested: boolean,
): Promise<ToolCallBlockResult | undefined> {
  const rawPath = await resolveInterpreterScriptPath(execution, request.shellDirectory ?? request.cwd);
  const script: LocalScriptExecution = { segmentId: execution.segmentId, rawPath, invocation: execution.invocation, shellHint: false, via: "direct" };
  if (await isPassedOver(request, script, visited, nested)) {
    return undefined;
  }
  const read = await readScriptForInspection(state, ctx, request, script, visited, nested);
  if ("block" in read) {
    return read.block;
  }
  if ("skip" in read) {
    return undefined;
  }
  for (const content of read.contents) {
    const found = analyzeInterpreterScript(content, execution.language, rawPath);
    const findings = nested ? found.findings.filter(({ marker }) => KEPT_BELOW_A_SCRIPT.has(marker)) : found.findings;
    const analysis = await withOwnSignals({ ...found, findings }, content, execution.language, !nested);
    const blockResult = await evaluateInterpreterAnalysis(nested ? refusalsOnly(state, "started file") : state, ctx, request, script, analysis, scriptsStartedFrom(visited, nested));
    if (blockResult) {
      return blockResult;
    }
  }
  return undefined;
}

const NODE_RESOLUTION_SUFFIXES = ["", ".js", ".mjs", ".cjs", ".ts", "/index.js", "/index.mjs", "/index.ts"];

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
const ENVIRONMENT_LISTING_MARKERS: ReadonlySet<string> = new Set(["env-dump", "awk-environment"]);
const KEPT_BELOW_A_SCRIPT: ReadonlySet<string> = new Set([...ENVIRONMENT_LISTING_MARKERS, "environment-file"]);

async function evaluateInterpreterAnalysis(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  analysis: InterpreterScriptAnalysis,
  visitedScripts: Set<string>,
): Promise<ToolCallBlockResult | undefined> {
  const findingBlock = await evaluateClearScriptFindings(state, ctx, request, script, analysis.findings);
  if (findingBlock) return findingBlock;

  const lenient = dryRuns.get(state)?.judges ? state : refusalsOnly(state, "started file");
  const folders = analysis.changesFolder ? [] : request.codeFolders ?? [];
  const startsHere = folders.length === 1 && folders[0] === realFolder(request.shellDirectory ?? request.cwd);
  const commandBlock = await evaluateInterpreterCommands(ctx, startsHere ? request : inUnknownFolder(request), analysis.commands, { state, lenient }, {
    sourceKind: "local-script",
    sourcePath: script.rawPath,
    snippetLabel: script.invocation,
    exactCommandAllow: false,
    visitedScripts,
  });
  if (commandBlock) return commandBlock;

  for (const access of analysis.pathAccesses) {
    const accessBlock = await evaluateInterpreterPathAccess(access.onlyClearDangers ? lenient : state, ctx, request, script, access);
    if (accessBlock) {
      return accessBlock;
    }
  }
  const relativeBlock = await evaluateRelativeCodePaths(ctx, request, script, analysis.relativeAccesses, folders, { state, lenient });
  if (relativeBlock) return relativeBlock;
  const unclear = analysis.findings.find(({ severity }) => severity === "unclear");
  return unclear && evaluateScriptFinding(state, ctx, request, script, unclear);
}

async function evaluateRelativeCodePaths(
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  accesses: InterpreterScriptAnalysis["relativeAccesses"],
  folders: readonly string[],
  { state, lenient }: { readonly state: GuardMeSessionState; readonly lenient: GuardMeSessionState },
): Promise<ToolCallBlockResult | undefined> {
  for (const access of request.links?.length ? accesses : []) {
    const block = await evaluateLinkedCodePath(state, ctx, request, script, access);
    if (block) return block;
  }
  for (const access of folders.length > 0 ? accesses : []) {
    const block = await evaluateOutsideCodePath(access.onlyClearDangers ? lenient : state, ctx, request, script, access, folders);
    if (block) return block;
  }
  return undefined;
}

async function evaluateInterpreterCommands(
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  commands: InterpreterScriptAnalysis["commands"],
  judges: { readonly state: GuardMeSessionState; readonly lenient: GuardMeSessionState },
  source: ScriptContentInspectionOptions,
): Promise<ToolCallBlockResult | undefined> {
  for (const [judge, group] of [
    [judges.state, commands.filter(({ onlyClearDangers }) => !onlyClearDangers)],
    [judges.lenient, commands.filter(({ onlyClearDangers }) => onlyClearDangers)],
  ] as const) {
    const block = await evaluateScriptContentInspection(judge, ctx, request, { commandBearing: group.length > 0, commands: group }, source);
    if (block) return block;
  }
  return undefined;
}

async function evaluateClearScriptFindings(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  findings: readonly ScriptFinding[],
): Promise<ToolCallBlockResult | undefined> {
  const ordered = findings.filter(({ severity }) => severity !== "unclear")
    .sort((a, b) => (FINDING_SEVERITY_ORDER[a.severity] ?? 1) - (FINDING_SEVERITY_ORDER[b.severity] ?? 1));
  for (const found of ordered) {
    if (ENVIRONMENT_LISTING_MARKERS.has(found.marker)) {
      noteEnvironmentListing();
      continue;
    }
    const block = await evaluateScriptFinding(state, ctx, request, script, found);
    if (block) return block;
  }
  return undefined;
}

async function evaluateLinkedCodePath(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  access: InterpreterScriptAnalysis["relativeAccesses"][number],
): Promise<ToolCallBlockResult | undefined> {
  const base = request.shellDirectory ?? request.cwd;
  const follow = linkFollower(request.links ?? []);
  const use: LinkUse = REMOVAL_ACTIONS.has(access.action) && !access.path.endsWith("/") ? { users: [] } : {};
  for (const { place } of await follow.places(resolvePath(base, access.path), use)) {
    const block = isControlPath(place, access.action) ? await evaluateInterpreterPathAccess(state, ctx, request, script, { ...access, path: place }) : undefined;
    if (block) {
      return block;
    }
  }
  return undefined;
}

// Code changes a file outside only when the name leads outside from each folder in which the code can start.
async function evaluateOutsideCodePath(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  access: ScriptPathAccess,
  folders: readonly string[],
): Promise<ToolCallBlockResult | undefined> {
  const judged = await Promise.all(folders.map((shellDirectory) => judgeCodePath(state, { ...request, shellDirectory }, script, access)));
  if (!judged.every((found) => found !== undefined && !("error" in found) && !found.isInsideProject && found.decision.outcome === "deny")) return undefined;
  const [first] = judged;
  return first && !("error" in first) ? handleCodePath(state, ctx, script, access, first) : undefined;
}

async function evaluateInterpreterPathAccess(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  access: ScriptPathAccess,
): Promise<ToolCallBlockResult | undefined> {
  const judged = await judgeCodePath(state, request, script, access);
  if (!judged) return undefined;
  return "error" in judged ? uninspectableScriptBlock(state, ctx, request, script, access.path, judged.error) : handleCodePath(state, ctx, script, access, judged);
}

interface JudgedCodePath {
  readonly pathRequest: PolicyRequest;
  readonly decision: PolicyDecision;
  readonly isInsideProject: boolean;
}

async function judgeCodePath(
  state: GuardMeSessionState,
  request: PolicyRequest,
  script: LocalScriptExecution,
  access: ScriptPathAccess,
): Promise<JudgedCodePath | { readonly error: string } | undefined> {
  const normalized = await normalizeTargets([access.path], request.cwd, state.homeDir, true, request.shellDirectory);
  if ("error" in normalized) return normalized;
  const target = normalized.targets[0];
  if (!target) return undefined;
  const use: LinkUse = REMOVAL_ACTIONS.has(access.action) && !access.path.endsWith("/") ? { users: [] } : {};
  const follow = request.links?.length && target.absolutePath !== undefined ? linkFollower(request.links) : undefined;
  const places = (await follow?.places(target.absolutePath ?? "", use) ?? []).map(({ place }) => place);
  const placed = await normalizeTargets(places, request.cwd, state.homeDir);
  const behind = "targets" in placed ? placed.targets : [];
  const pathRequest: PolicyRequest = {
    toolName: request.toolName,
    action: access.action,
    cwd: request.cwd,
    targets: [{ ...target, action: access.action }, ...behind.map((placed) => ({ ...placed, raw: target.raw, action: access.action, fromEnteredFolder: true as const }))],
    fingerprintSeed: `interpreter-script-path:${script.rawPath}:${access.line}:${access.path}`,
    reasonCode: "script-content-denied",
  };
  const decision = evaluatePolicyRequest({ policy: state.config.config, request: pathRequest, warnedFingerprints: currentWarnedFingerprints(state) });
  return { pathRequest, decision, isInsideProject: target.isInsideProject === true };
}

async function handleCodePath(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  script: LocalScriptExecution,
  access: ScriptPathAccess,
  { pathRequest, decision }: JudgedCodePath,
): Promise<ToolCallBlockResult | undefined> {
  const handled = await handlePolicyDecision(state, ctx, pathRequest, decision);
  return handled
    ? block(`GuardMe blocked script ${script.rawPath} at line ${access.line} before execution: it would ${access.action} '${redactSensitiveText(access.path)}'. Code: ${redactSensitiveText(access.preview)}\n\n${handled.reason}`)
    : undefined;
}

async function evaluateScriptFinding(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  script: LocalScriptExecution,
  found: ScriptFinding,
): Promise<ToolCallBlockResult | undefined> {
  const synthetic = interpreterFindingRequest(request, script, found);
  const decision = scriptFindingDecision(state.config.config, synthetic, found.severity, found.reason, found.marker, currentWarnedFingerprints(state));
  const handled = await handlePolicyDecision(state, ctx, synthetic, decision);
  return handled
    ? block(`GuardMe blocked script ${script.rawPath} at line ${found.line} before execution: ${found.reason.replace(/\.$/u, "")}. Code: ${redactSensitiveText(found.preview)}\n\n${handled.reason}`)
    : undefined;
}

function interpreterFindingRequest(parentRequest: PolicyRequest, script: LocalScriptExecution, { severity, line, marker, preview }: ScriptFinding): PolicyRequest {
  const place = severity === "unclear" ? marker : `${script.rawPath}:${line}:${marker}`;
  return {
    toolName: parentRequest.toolName,
    action: "shell",
    cwd: parentRequest.cwd,
    command: script.invocation,
    targets: [{ kind: "tool", raw: `interpreter-script:${place}` }],
    riskHint: "dangerous",
    fingerprintSeed: severity === "unclear" ? `interpreter-script:${marker}` : `interpreter-script:${script.rawPath}:${marker}:${line}:${preview}`,
    reasonCode: "script-content-denied",
  };
}

const FOLDER_CHANGES: ReadonlySet<string> = new Set(["cd", "pushd", "popd"]);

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
  let links = parentRequest.links ?? [];
  let following = parentRequest;
  let isLost = false;
  for (const command of scriptInspectionOrder(inspection.commands)) {
    const parent = isLost ? inUnknownFolder(following) : following;
    const words = extractCommandWords(command.command);
    following = afterBuild(following, words);
    const wasLost = isLost;
    isLost ||= words.segments.some(({ commandName = "" }) => FOLDER_CHANGES.has(commandName));
    const derived = await scriptCommandPolicyRequest(parentRequest, command, source, state.homeDir, shellDirectory, links);
    const block = await inspectScriptCommand(state, ctx, command, source, derived, { parentRequest, parent, shellDirectory, links });
    if (block === "skip") continue;
    if (block) return block;
    if ("error" in derived) return undefined;
    const entered = trackedDirectoryChange(command, derived.request, source.shellFacts);
    if (entered !== undefined) {
      shellDirectory = entered;
      isLost = wasLost;
    }
    links = derived.request.links ?? links;
  }

  return undefined;
}

type ScriptLineResult = ToolCallBlockResult | "skip" | undefined;

async function inspectScriptCommand(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  command: ExtractedScriptCommand,
  source: ScriptContentInspectionOptions,
  derived: Awaited<ReturnType<typeof scriptCommandPolicyRequest>>,
  context: { readonly parentRequest: PolicyRequest; readonly parent: PolicyRequest; readonly shellDirectory: string | undefined; readonly links: readonly MadeLink[] },
): Promise<ScriptLineResult> {
  if ("error" in derived) {
    if (source.nestedScriptsOnly) return "skip";
    return handleUninspectableScriptContent(state, ctx, context.parentRequest, source, derived.error);
  }
  const block = await inspectScriptLine(state, ctx, context.parentRequest, derived, command, source, context);
  if (block) return block;
  return inspectNestedLocalScripts(state, ctx, context.parent, derived.request, source);
}

async function inspectScriptLine(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  parentRequest: PolicyRequest,
  derived: ClassifiedShellRequest,
  command: ExtractedScriptCommand,
  source: ScriptContentInspectionOptions,
  { shellDirectory, links }: { shellDirectory: string | undefined; links: readonly MadeLink[] },
): Promise<ScriptLineResult> {
  const lineBlock = await scriptLineBlock(state, ctx, derived, command, source);
  if (!dryRuns.get(state)?.judges || source.nestedScriptsOnly) return lineBlock;
  for (const part of partsOf(command)) {
    const derivedPart = await scriptCommandPolicyRequest(parentRequest, part, source, state.homeDir, shellDirectory, links);
    if ("error" in derivedPart) continue;
    const partBlock = await scriptLineBlock(state, ctx, derivedPart, part, source);
    if (partBlock && partBlock !== "skip") return partBlock;
  }
  return lineBlock;
}

function partsOf(command: ExtractedScriptCommand): readonly ExtractedScriptCommand[] {
  const texts = new Set(extractExecutableCommandSegments(command.command).map(({ originalText }) => originalText));
  return texts.size > 1 ? [...texts].map((text) => ({ ...command, command: text, normalizedCommand: text })) : [];
}

function scriptInspectionOrder(commands: ScriptContentExtractionResult["commands"]): ScriptContentExtractionResult["commands"] {
  if (!commands.some(({ context }) => context === "heredoc-shell")) return commands;
  const ordered = [...commands];
  ordered.sort((a, b) => a.lineStart - b.lineStart);
  return ordered;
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
  classified: ClassifiedShellRequest,
  command: ExtractedScriptCommand,
  source: ScriptContentInspectionOptions,
): Promise<ToolCallBlockResult | "skip" | undefined> {
  const derived = dryRuns.get(state)?.judges ? withoutComputedPaths(classified) : classified;
  const readable = readablePart(derived.commandClassification, command);
  const decision = source.nestedScriptsOnly ? undefined : evaluatePolicyRequest({
    policy: state.config.config,
    request: derived.request,
    commandClassification: readable ?? derived.commandClassification,
    warnedFingerprints: currentWarnedFingerprints(state),
  });
  if (readable && !(decision?.outcome === "deny" && decision.hard)) return "skip";
  if (decision?.outcome !== "deny" && (source.visitedScripts || source.visitedPackageScripts) && derived.request.command) {
    const nested = await inspectNestedNodePackageScripts(state, ctx, derived.request, source.visitedPackageScripts);
    if (nested) return nested;
  }
  if (!decision) return undefined;
  if (source.allowCommandDefaultDeny && isCommandDefaultDenyDecision(decision) && !runsCodeFromInput(derived.request.command ?? "")) {
    return "skip";
  }
  const handled = await handleScriptLineDecision(state, ctx, derived, decision, source);
  return handled ? block(formatScriptContentBlockReason(source.sourceKind, source.sourcePath, command, handled.reason)) : undefined;
}

async function handleScriptLineDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  derived: ClassifiedShellRequest,
  decision: PolicyDecision,
  source: ScriptContentInspectionOptions,
): Promise<ToolCallBlockResult | undefined> {
  const approvals = { entries: source.approvedSegments };
  const handled = await handleScriptCommandDecision(state, ctx, derived.request, decision, approvals);
  if (handled || !isInspectionReview(decision)) return handled;
  const ordinary = ordinaryDecisionAfterReview(state, derived, source.allowCommandDefaultDeny);
  return handleScriptCommandDecision(state, ctx, derived.request, ordinary, approvals);
}

function readablePart(classification: ClassifiedShellRequest["commandClassification"], { command }: ExtractedScriptCommand): ClassifiedShellRequest["commandClassification"] | undefined {
  if (classification.inspectionError !== "source" || !command.includes(COMPUTED_ARGUMENT)) return undefined;
  const { inspectionError: _error, review: _review, ...rest } = classification;
  return { ...rest, hardDenied: extractExecutableCommandSegments(command).some((segment) => segment.hardDenied && !segment.classification.inspectionError) };
}

function askNowAfterAnApproval(state: GuardMeSessionState, decision: PolicyDecision): PolicyDecision {
  return decision.outcome === "coach" && hasPersonApproval() && !usesAgentApprovalMode(state) ? askInsteadOfCoaching(decision) : decision;
}

async function handleScriptCommandDecision(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  judged: PolicyDecision,
  approvals?: ScriptApprovalCache,
): Promise<ToolCallBlockResult | undefined> {
  const decision = askNowAfterAnApproval(state, judged);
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
  const judged = dryRuns.get(state)?.judges === "inline code" ? refusalsOnly(state, "started file") : state;
  return inspectScriptsStartedBy(judged, ctx, shellDirectory ? { ...parentRequest, shellDirectory } : parentRequest, command, source.visitedScripts, source.approvedSegments);
}

async function inspectScriptsStartedBy(
  state: GuardMeSessionState,
  ctx: GuardedToolCallContext,
  request: PolicyRequest,
  command: string,
  visitedScripts: Set<string>,
  approvedSegments?: Set<string>,
): Promise<ToolCallBlockResult | undefined> {
  const words = extractCommandWords(command);
  const carried = carriedCommandsOf(words).map(({ text, segmentId, fromVariable }) => ({ text, from: afterBuild(startsWhereTheCallDoes(request, words, segmentId, state.homeDir) ? request : inUnknownFolder(request), words, segmentId), judged: fromVariable ? refusalsOnly(state, dryRuns.get(state)?.judges) : state }));
  for (const { text, from, judged } of [{ text: command, from: request, judged: state }, ...carried]) {
    for (const { placed, script } of detectLocalScriptExecutions(text).flatMap((found) => whereScriptStarts(from, text, found, state.homeDir))) {
      const blockResult = await inspectLocalScriptBeforeExecution(judged, ctx, placed, script, visitedScripts, approvedSegments);
      if (blockResult) {
        return blockResult;
      }
    }
    const codeBlock = await inspectCodeOfCommand(judged, ctx, from, text, visitedScripts, true);
    if (codeBlock) {
      return codeBlock;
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

async function readSmallTextFile(path: string): Promise<string | undefined> {
  try {
    const stats = await stat(path);
    if (!stats.isFile() || stats.size > MAX_INSPECTABLE_SCRIPT_BYTES) return undefined;
    const content = await readFile(path, "utf8");
    return content.includes("\0") ? undefined : content;
  } catch {
    return undefined;
  }
}

async function reconstructedEditContent(input: Record<string, unknown>, request: PolicyRequest): Promise<string | undefined> {
  const pathTarget = request.targets.find((target): target is PathTarget => target.kind === "path");
  const path = pathTarget?.canonicalPath ?? pathTarget?.absolutePath;
  const edits = Array.isArray(input.edits) ? input.edits.filter(isRecord) : [];
  if (!path || edits.length === 0) {
    return undefined;
  }

  let content = await readSmallTextFile(path);
  if (content === undefined) {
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
): Promise<{ readonly content: string } | { readonly error: string; readonly missing?: true }> {
  const path = target.canonicalPath ?? target.absolutePath;
  if (!path) {
    return { error: `Local script '${script.rawPath}' could not be resolved safely.` };
  }

  let stats: Awaited<ReturnType<typeof stat>>;
  try {
    stats = await stat(path);
  } catch (error) {
    const missing = isNodeError(error) && (error.code === "ENOENT" || error.code === "ENOTDIR");
    return { error: `Local script '${script.rawPath}' could not be inspected: ${formatPathResolutionError(error)}.`, ...(missing ? { missing } : {}) };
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
    const result = await inspectPackageScriptAt(state, ctx, request, script, visitedScripts, request.shellDirectory);
    return result === "missing" ? undefined : result;
  }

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
  const isEntered = request.targets.some((target) => target.kind === "path" && target.directoryChange === true && target.absolutePath !== undefined &&
    isPathInside(target.absolutePath, packageJsonTarget.absolutePath ?? ""));

  const readRequest: PolicyRequest = {
    toolName: request.toolName,
    action: "read",
    cwd: request.cwd,
    targets: [isEntered ? packageJsonTarget : { ...packageJsonTarget, directoryChange: true }],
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
  outerLinks: readonly MadeLink[] = parentRequest.links ?? [],
): Promise<ClassifiedShellRequest | { readonly error: string }> {
  const dirnameResolved = source.scriptDirectory ? resolveScriptDirnameZero(command.command, source.scriptDirectory) : command.command;
  const resolved = hideChangedHome(source.shellFacts ? substituteResolvedVariables(dirnameResolved, command.lineStart, source.shellFacts.variables) : dirnameResolved);
  const { command: commandText, doubt, onlyNamedLikeSecrets }: WrittenOutPatterns = shellDirectory && command.context === "package-json-script" && startsPlainShell()
    ? await writeOutReadPatterns(resolved, shellDirectory, homeDir) : { command: resolved };
  const printChecked = withoutSecretPrint(classifyShellWithProvenance(commandText, command.command), command.command, source.tracedBy);
  const place = { cwd: parentRequest.cwd, ...(homeDir ? { homeDir } : {}), ...(shellDirectory ? { baseDirectory: shellDirectory } : {}) };
  const commandClassification = source.sourceKind === "local-script" ? await withoutOwnSignal(printChecked, commandText, false, place) : printChecked;
  const written = await shellCommandTargets(commandClassification, parentRequest.cwd, homeDir, shellDirectory, outerLinks);
  const targets = "error" in written || !onlyNamedLikeSecrets ? written : await withOtherListedFiles(written, { onlyNamedLikeSecrets }, place);
  const classified = "error" in targets ? unresolvedShellPath(commandClassification, targets.error) : withDoubt(commandClassification, doubt ?? targets.doubt);
  const links = "error" in targets || targets.links.length === 0 ? outerLinks : targets.links;
  return {
    request: {
      toolName: parentRequest.toolName,
      action: commandClassification.primaryAction,
      cwd: parentRequest.cwd,
      command: commandText,
      ...shellProvenance(classified, commandText, command.command),
      targets: [
        ...("error" in targets ? [] : targets.targets),
        { kind: "tool", raw: `${source.sourceKind}:${source.sourcePath ?? source.snippetLabel}:${command.lineStart}:${command.preview}` },
      ],
      ...("error" in targets ? {} : { shellArguments: targets.shellArguments }),
      riskHint: commandClassification.risk,
      fingerprintSeed: `${source.sourceKind}:${source.sourcePath ?? source.snippetLabel}:${command.context}:${command.lineStart}:${command.normalizedCommand}`,
      reasonCode: "script-content-denied",
      policyMissingReason: `${source.sourceKind === "local-script" ? "Local script" : "Proposed file content"} contains an unapproved command at line ${command.lineStart}: ${command.preview}.`,
      policyMissingGuidance: `Do not write or run generated scripts with unapproved commands. Use safe built-in tools when possible. ${ASK_BY_RETRY}`,
      policyMissingRecommendation: "Request user approval for the exact extracted command before retrying.",
      requiresExactCommandAllow: source.exactCommandAllow ?? true,
      ...scriptRequestScope(parentRequest, source, shellDirectory, links),
    },
    commandClassification: classified,
  };
}

function scriptRequestScope(
  { scratchRoots }: PolicyRequest,
  { sourcePath }: ScriptInspectionSource,
  shellDirectory: string | undefined,
  links: readonly MadeLink[],
): Pick<PolicyRequest, "scriptPath" | "scratchRoots" | "shellDirectory" | "links"> {
  return {
    ...(sourcePath ? { scriptPath: sourcePath } : {}),
    ...(scratchRoots ? { scratchRoots } : {}),
    ...(shellDirectory ? { shellDirectory } : {}),
    ...(links.length > 0 ? { links } : {}),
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

async function reloadPolicyIfChanged(state: GuardMeSessionState): Promise<GuardMeSessionState> {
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

const REMOVES_LINKS: ReadonlySet<string> = new Set(["rm", "unlink"]);

function linkEntryNames(accesses: readonly CommandPathAccess[], { segments }: ReturnType<typeof extractCommandWords>): ReadonlySet<string> {
  const usesEntry = ({ rawPath, segmentId }: CommandPathAccess): boolean => {
    const index = segments.findIndex((segment) => segment.segmentId === segmentId);
    const segment = segments[index];
    const nameOf = (found: ExecutableCommandSegment | undefined) => basename(found?.argv[0] ?? "");
    const isPlainWord = segment?.argv.includes(rawPath) === true && !segment.invocation.redirects.some(({ target }) => target.value === rawPath);
    if (!segment || !isPlainWord) return false;
    if (REMOVES_LINKS.has(nameOf(segment))) return true;
    if (nameOf(segment) !== "ln") return false;
    const call = linkCall(segment.argv.slice(1));
    const onlyRemovedBefore = segment.inOrder === true && segments.slice(0, index).every((earlier) => REMOVES_LINKS.has(nameOf(earlier)) ||
      ((earlier.action === "read" || earlier.action === "list") && earlier.classification.pathAccesses.every(({ action }) => action === "read" || action === "list")));
    return call.destination === rawPath && !call.names.includes(rawPath) && call.mode !== "directory" &&
      (call.keepsLink || call.mode === "literal" || onlyRemovedBefore);
  };
  const through = new Set(accesses.filter((access) => !usesEntry(access)).map(({ rawPath }) => rawPath));
  return new Set(accesses.map(({ rawPath }) => rawPath).filter((rawPath) => !through.has(rawPath)));
}

async function filesChangedByPattern({ segments }: ReturnType<typeof extractCommandWords>, accesses: readonly CommandPathAccess[], options: ShellPathOptions): Promise<readonly PathTarget[]> {
  const patterns = new Set(segments.flatMap(({ invocation: { words, redirects } }) =>
    [...words, ...redirects.map(({ target }) => target)].filter(({ dynamic, value }) => dynamic && SCRIPT_GLOB_CHARACTERS.test(value) && !/[$`]/u.test(value)).map(({ value }) => value)));
  const changed = accesses.filter(({ rawPath, action }) => (action === "write" || action === "edit") && patterns.has(rawPath));
  const found = await Promise.all(changed.map(async ({ rawPath, action }) => {
    const files = await wildcardFiles(expandHome(rawPath, options.homeDir), options.baseDirectory ?? options.cwd, MAX_LOOP_PATHS) ?? [];
    return Promise.all(files.map((file) => normalizePolicyPath(file, options).then((path) => ({ ...pathTargetFromNormalizedPath(path), raw: file, action }))));
  }));
  return found.flat();
}

async function shellCommandTargets(
  commandClassification: ReturnType<typeof classifyShellCommand>,
  cwd: string,
  homeDir: string | undefined,
  baseDirectory?: string,
  outerLinks: readonly MadeLink[] = [],
): Promise<ShellCommandTargets | { readonly error: string }> {
  const words = extractCommandWords(commandClassification.rawCommand);
  const options = { cwd, shellExpansion: true, ...(homeDir ? { homeDir } : {}), ...(baseDirectory ? { baseDirectory } : {}) };
  const normalized = await normalizeShellTargets(commandClassification, words, options);
  if ("error" in normalized) return normalized;
  const named = await checkedShellArguments(words, options);
  if ("error" in named) return named;
  const accesses = commandClassification.pathAccesses;
  const elsewhere = namesOnlyInEnteredFolders(words, accesses, options);
  const fromHere = normalized.targets.filter(({ raw }) => !elsewhere.has(raw));
  const targets = [...fromHere, ...await namesInEnteredFolders(words, accesses, options)].flatMap((target) => markShellTarget(target, accesses));
  await putLoopValues(commandClassification.rawCommand, words, targets, options);
  const { made, behind, reach } = await followShellTargets(commandClassification, words, targets, named, options, outerLinks);
  targets.push(...behind);
  const madeFolders = mktempFolders(commandClassification.rawCommand, process.env, cwd);
  const isMade = ({ absolutePath }: PathTarget) => absolutePath !== undefined && madeFolders.some((folder) => absolutePath !== folder && isPathInside(folder, absolutePath));
  if (targets.some(isMade)) targets.splice(0, targets.length, ...targets.map((target) => isMade(target) ? markFreshFolder(target, madeFolders) : target));
  targets.push(...await filesChangedByPattern(words, commandClassification.pathAccesses, options));
  const mutationTargets = await protectedMutationDescendantTargets(commandClassification.primaryAction, targets);
  const searchTargets = await outsideSearchTargets(targets, recursiveSearchRoots(words.segments));
  return {
    targets: [...searchTargets.targets, ...protectedShellDiscoveryTargets(words.segments), ...mutationTargets, ...searchTargets.descendants],
    shellArguments: named.filter((argument) => !isMade(argument)),
    ...(normalized.doubt === undefined ? {} : { doubt: normalized.doubt }),
    ...reach,
    links: made.links,
  };
}

async function checkedShellArguments(words: CommandWords, options: NormalizePolicyPathOptions): Promise<readonly ShellArgument[] | { readonly error: string }> {
  try {
    return await shellArguments(words, options) ?? { error: "GuardMe cannot check this many names from this many folders in one call. Change the folder in fewer steps, or run the commands in separate calls." };
  } catch (error) {
    if (!isPathPermissionError(error)) throw error;
    return { error: pathResolutionFailure(error) };
  }
}

async function normalizeShellTargets(classified: ReturnType<typeof classifyShellCommand>, words: CommandWords, options: ShellPathOptions): Promise<{ targets: PathTarget[]; doubt?: string } | { readonly error: string }> {
  const linkEntries = linkEntryNames(classified.pathAccesses, words);
  const normalized: { targets: PathTarget[]; doubt?: string } = { targets: [] };
  for (const rawPath of classified.targetPaths) {
    const found = await normalizeTargets([rawPath], options.cwd, options.homeDir, true, options.baseDirectory, undefined, linkEntries);
    if ("targets" in found) {
      normalized.targets.push(...found.targets);
      continue;
    }
    // A shell allow must not override a path the OS prevented us from checking.
    if (found.permissionDenied) return found;
    const accesses = classified.pathAccesses.filter((access) => access.rawPath === rawPath);
    if (accesses.some((access) => CHANGE_ACTIONS.has(access.action) && !access.byVariable)) return found;
    if (accesses.length === 0 || accesses.some((access) => !access.byVariable)) normalized.doubt ??= found.error;
  }
  return normalized;
}

function markShellTarget(target: PathTarget, effects: readonly CommandPathAccess[]): readonly PathTarget[] {
  const accesses = effects.filter(({ rawPath }) => rawPath === target.raw);
  const actions = new Set(accesses.map(({ action }) => action));
  const existenceCheck = accesses.length > 0 && accesses.every((access) => access.existenceOnly);
  const directoryChange = accesses.some((access) => access.directoryChange);
  const byVariable = accesses.length > 0 && accesses.every((access) => access.byVariable);
  const marked = { ...target, ...(byVariable ? { byVariable: true as const } : {}), ...(existenceCheck ? { existenceCheck: true } : {}), ...(directoryChange ? { directoryChange: true } : {}) };
  return actions.size > 0 ? [...actions].map((action) => ({ ...marked, action })) : [marked];
}

async function followShellTargets(classified: ReturnType<typeof classifyShellCommand>, words: CommandWords, targets: readonly PathTarget[], named: readonly ShellArgument[], options: ShellPathOptions, outerLinks: readonly MadeLink[]) {
  let made = await linksOfCall(classified, words, targets, options, outerLinks);
  let behind = await targetsBehindLinks(classified, words, targets, made, options);
  let reach = await reachedPaths(classified, words, [...targets, ...behind], named, options, made);
  if (reach.links.length > 0) {
    made = { ...made, links: [...made.links, ...reach.links] };
    const again = await targetsBehindLinks(classified, words, targets, made, options);
    if (again.length > behind.length) {
      behind = again;
      reach = await reachedPaths(classified, words, [...targets, ...behind], named, options, made);
    }
  }
  return { made, behind, reach };
}

function markFreshFolder(target: PathTarget, folders: readonly string[]): PathTarget {
  const { absolutePath = "", canonicalPath = absolutePath } = target;
  const holder = folders.find((folder) => isPathInside(folder, absolutePath)) ?? absolutePath;
  const below = absolutePath.slice(holder.length);
  return { ...target, absolutePath: holder, canonicalPath: canonicalPath.endsWith(below) ? canonicalPath.slice(0, -below.length) : holder, fresh: holder };
}

const LOOP_NAME = /\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))/gu;
const PLAIN_LOOP_VALUE = /^[\w@%+=:,./-]+$/u;
const QUOTED_LOOP_VALUE = /^(?!-)[^\0-\u001f\u007f$`]+$/u;
const MAX_LOOP_PATHS = 256;

async function putLoopValues(command: string, words: ReturnType<typeof extractCommandWords>, targets: PathTarget[], options: ShellPathOptions): Promise<void> {
  if (!targets.some(({ raw }) => raw.includes("$"))) return;
  const lists = new Map<string, ShellLoopList[]>();
  for (const loop of shellLoopLists(command)) {
    if (!Object.hasOwn(process.env, loop.name)) lists.set(loop.name, [...(lists.get(loop.name) ?? []), loop]);
  }
  if (lists.size === 0) return;
  const uses = words.segments.flatMap(({ sourceKind, invocation }) =>
    [...invocation.words, ...invocation.redirects.map(({ target }) => target)].map(({ value, start, end }) => ({
      value, sameShell: sourceKind !== "shell-wrapper",
      isQuoted: (sourceKind === "top-level" || sourceKind === "pipeline") && /^"[^"\\`]*"$/u.test(command.slice(start, end)),
    })));
  const isReadBefore = (name: string) => {
    const first = Math.min(...(lists.get(name) ?? []).map(({ start }) => start));
    return new RegExp(String.raw`\$(?:\{${name}|${name})(?!\w)`, "u").test(command.slice(0, first));
  };
  const isSetBefore = (raw: string, names: readonly string[]) => {
    const found = uses.filter(({ value }) => value === raw);
    return found.length > 0 && found.every(({ sameShell }) => sameShell) && !names.some(isReadBefore);
  };
  const isQuotedEverywhere = (raw: string) => uses.every(({ value, isQuoted }) => value !== raw || isQuoted);
  const valuesIn = (name: string, folder: string) => loopValuesIn(lists.get(name) ?? [], folder, options.homeDir);
  const kept: PathTarget[] = [];
  for (const target of targets) {
    const { raw, absolutePath = "" } = target;
    const names = [...new Set([...raw.matchAll(LOOP_NAME)].map(([, braced, plain]) => braced ?? plain ?? ""))];
    const isRead = names.length > 0 && !/[$`]/u.test(raw.replace(LOOP_NAME, "")) && names.every((name) => lists.has(name)) &&
      absolutePath.endsWith(`/${raw}`) && !target.directoryChange && !target.existenceCheck && isSetBefore(raw, names);
    const folder = absolutePath.slice(0, -raw.length - 1) || "/";
    const paths = isRead ? await pathsForLoop(raw, names, (name) => valuesIn(name, folder), isQuotedEverywhere(raw)) : undefined;
    kept.push(...await placeLoopPaths(target, folder, paths, options));
  }
  targets.splice(0, targets.length, ...kept);
}

async function loopValuesIn(lists: readonly ShellLoopList[], folder: string, homeDir: string | undefined): Promise<readonly string[] | undefined> {
  const values: string[] = [];
  for (const { value: typed, dynamic } of lists.flatMap((loop) => loop.values)) {
    const value = dynamic && typed.startsWith("~/") && homeDir ? `${homeDir}${typed.slice(1)}` : typed;
    if ((!dynamic || value !== typed) && PLAIN_LOOP_VALUE.test(value)) {
      values.push(value);
      continue;
    }
    if (!dynamic || /[$`]|^~/u.test(value)) return undefined;
    const files = await loopGlobValues(value, folder);
    if (!files) return undefined;
    values.push(...files);
  }
  return values.length > 0 && values.length <= MAX_LOOP_PATHS ? values : undefined;
}

async function loopGlobValues(value: string, folder: string): Promise<readonly string[] | undefined> {
  const unread = [...value.matchAll(/\{([^{},]*)\}/gu)].some(([, inner = ""]) => inner.includes("..") && braceRange(inner, MAX_LOOP_PATHS) === undefined);
  const values: string[] = [];
  for (const choice of unread ? [""] : braceChoices(value, MAX_LOOP_PATHS) ?? [""]) {
    const files = SCRIPT_GLOB_CHARACTERS.test(choice) ? await wildcardFiles(choice, folder, MAX_LOOP_PATHS) : [choice];
    if (choice === "" || files === undefined || files.some((file) => !QUOTED_LOOP_VALUE.test(file))) return undefined;
    values.push(...(files.length > 0 ? files : [choice]));
  }
  return values;
}

async function pathsForLoop(raw: string, names: readonly string[], valuesOf: (name: string) => Promise<readonly string[] | undefined>, quoted: boolean): Promise<readonly string[] | undefined> {
  let paths = [raw];
  for (const name of names) {
    const values = await valuesOf(name);
    if (!values || paths.length * values.length > MAX_LOOP_PATHS || (!quoted && !values.every((value) => PLAIN_LOOP_VALUE.test(value)))) return undefined;
    paths = paths.flatMap((path) => values.map((value) => path.replace(LOOP_NAME, (reference, braced: string | undefined, plain: string | undefined) => (braced ?? plain) === name ? value : reference)));
  }
  return paths;
}

async function placeLoopPaths(target: PathTarget, folder: string, paths: readonly string[] | undefined, options: ShellPathOptions): Promise<readonly PathTarget[]> {
  if (!paths) return [target];
  const placed = await Promise.all(paths.map((path) => normalizePolicyPath(isAbsolute(path) ? path : `${folder}/${path}`, options).then(pathTargetFromNormalizedPath, () => undefined)));
  if (placed.includes(undefined)) return [target];
  return Promise.all(placed.flatMap((found) => found ? [withNamedContents({ ...target, ...found, raw: target.raw, fromEnteredFolder: true as const, loopValue: true as const })] : []));
}

interface ShellCommandTargets extends ReachedPaths {
  readonly targets: readonly PathTarget[];
  readonly shellArguments: readonly ShellArgument[];
  readonly doubt?: string;
}

interface ReachedPaths {
  readonly reached: readonly PathTarget[];
  readonly partialTrees: readonly PathTarget[];
  readonly links: readonly MadeLink[];
}

interface CallLinks {
  readonly links: readonly MadeLink[];
  readonly copies: readonly LinkedCopy[];
}

type ShellPathOptions = { readonly cwd: string; readonly homeDir?: string; readonly baseDirectory?: string };

const REMOVAL_ACTIONS: ReadonlySet<PolicyAction> = new Set(["delete", "move", "rename"]);
const CHANGE_ACTIONS: ReadonlySet<PolicyAction> = new Set(["write", "edit", "delete", "move", "rename"]);

const landingKeys = (classification: ReturnType<typeof classifyShellCommand>) =>
  new Set(classification.pathAccesses.flatMap(({ tree, segmentId }) => tree?.kind === "copy" ? [`${segmentId}\0${tree.destination}`] : []));

const startFolderOf = ({ fromEnteredFolder, startFolder, raw, absolutePath = "" }: PathTarget, base: string) => startFolder ??
  (fromEnteredFolder && !isAbsolute(raw) && absolutePath.endsWith(`/${raw}`) ? absolutePath.slice(0, -raw.length - 1) : base);

async function linksOfCall(
  classification: ReturnType<typeof classifyShellCommand>,
  words: ReturnType<typeof extractCommandWords>,
  targets: readonly PathTarget[],
  options: ShellPathOptions,
  outerLinks: readonly MadeLink[],
): Promise<CallLinks> {
  const makesLinks = ({ segments }: ReturnType<typeof extractCommandWords>) => segments.some(({ commandName }) => basename(commandName ?? "") === "ln");
  const linkedCopies = classification.pathAccesses.filter(({ tree }) => tree?.kind === "copy" && tree.links !== undefined);
  const carried = carriedCommandTexts(words.segments);
  const outer = outerLinks.map(({ madeBy: _madeBy, ...link }) => link);
  if (!makesLinks(words) && linkedCopies.length === 0 && !carried.some((text) => /\bln\b/u.test(text))) return { links: outer, copies: [] };

  const commandOf = (segmentId: number) => words.segments.find((segment) => segment.segmentId === segmentId);
  const landings = landingKeys(classification);
  const { rawCommand } = classification;
  const tempFolders = new Set(mktempFolders(rawCommand, process.env, options.cwd));
  let codeRuns: ReadonlySet<number> | undefined;
  const runsCode = (segmentId: number) => {
    codeRuns ??= new Set([
      ...detectLocalScriptExecutions(rawCommand), ...detectInterpreterScriptExecutions(rawCommand), ...detectInlineInterpreterPrograms(rawCommand), ...detectPackageScriptExecutions(rawCommand),
    ].map((found) => found.segmentId));
    return codeRuns.has(segmentId);
  };
  const isUnread = ({ segmentId, commandName = "", argv }: ExecutableCommandSegment) => UNREAD_PROGRAMS.has(basename(commandName)) ||
    (commandName === "git" && rewritesWorkTree(argv)) || (commandName.startsWith("rsync") && argv.some((arg) => arg.startsWith("--del"))) || runsCode(segmentId);
  const earlier = (path: string, segmentId: number) => earlierLinkChanges(path, segmentId, {
    segments: words.segments, accesses: classification.pathAccesses, targets, tempFolders, landings, commandOf, isUnread,
  });
  const texts = assignedTexts(rawCommand);
  const assigned = (name: string, { sourceKind, invocation }: ExecutableCommandSegment) => {
    const at = sourceKind === "top-level" || sourceKind === "pipeline" ? invocation.words[0]?.start : undefined;
    return at === undefined || texts.size === 0 ? name : name.replace(/\$(?:\{(\w+)\}|(\w+))/gu, (reference, braced: string | undefined, bare: string | undefined) => {
      const text = texts.get(braced ?? bare ?? "");
      return text && text.position < at ? text.value : reference;
    });
  };
  const links = await symbolicLinks(words, options, earlier, CARRIED_SEGMENT_ID, assigned);

  const copies = await linkedCopyTargets(linkedCopies, targets, options);
  return { links: [...outer, ...links], copies };
}

interface EarlierLinkContext {
  readonly segments: readonly ExecutableCommandSegment[];
  readonly accesses: readonly CommandPathAccess[];
  readonly targets: readonly PathTarget[];
  readonly tempFolders: ReadonlySet<string>;
  readonly landings: ReadonlySet<string>;
  readonly commandOf: (segmentId: number) => ExecutableCommandSegment | undefined;
  readonly isUnread: (segment: ExecutableCommandSegment) => boolean;
}

function earlierLinkChanges(path: string, segmentId: number, context: EarlierLinkContext): readonly EarlierChange[] | undefined {
  const { segments, accesses, tempFolders, commandOf, isUnread } = context;
  const ordered = commandOf(segmentId)?.inOrder === true;
  const changes: EarlierChange[] = tempFolders.has(path) ? ["folder"] : [];
  const changeOf = (access: CommandPathAccess) => linkChangeOf(path, access, context);
  if (segmentId !== CARRIED_SEGMENT_ID && accesses.some((access) => access.segmentId === CARRIED_SEGMENT_ID && changeOf(access) !== undefined)) return undefined;
  for (const segment of segments) {
    if (segment.segmentId === segmentId) continue;
    const found = accesses.flatMap((access) => access.segmentId === segment.segmentId ? changeOf(access) ?? [] : []);
    const unread = isUnread(segment);
    if (found.length === 0 && !unread) continue;
    if (!ordered) return undefined;
    if (segment.segmentId >= segmentId) continue;
    changes.push(...found);
    if (unread) changes.push("unknown");
  }
  return changes;
}

function linkChangeOf(path: string, access: CommandPathAccess, { landings, targets, commandOf }: EarlierLinkContext): EarlierChange | undefined {
  if (!CHANGE_ACTIONS.has(access.action)) return undefined;
  const isRemoval = REMOVAL_ACTIONS.has(access.action) && !landings.has(`${access.segmentId}\0${access.rawPath}`);
  const touches = targets.some(({ raw, action, absolutePath }) => raw === access.rawPath && action === access.action && absolutePath !== undefined &&
    (isRemoval ? isPathInside(absolutePath, path) : isPathInside(path, absolutePath)));
  if (!touches) return undefined;
  if (isRemoval) return "removed";
  return commandOf(access.segmentId)?.commandName === "mkdir" ? "folder" : "written";
}

async function linkedCopyTargets(linkedCopies: readonly CommandPathAccess[], targets: readonly PathTarget[], options: ShellPathOptions): Promise<readonly LinkedCopy[]> {
  const base = options.baseDirectory ?? options.cwd;
  const copies: LinkedCopy[] = [];
  for (const { tree: plan, rawPath, action, segmentId } of linkedCopies) {
    if (plan?.kind !== "copy") continue;
    for (const target of targets) {
      const source = linkCopySource(target, rawPath, action);
      if (source === undefined) continue;
      const roots = await copyDestinationRoots(plan, target, startFolderOf(target, base), options.homeDir) ?? [];
      if (roots.length > 0) copies.push({ source, roots, made: plan.links === "made", madeBy: segmentId });
    }
  }
  return copies;
}

function linkCopySource(target: PathTarget, rawPath: string, action: PolicyAction): string | undefined {
  const { absolutePath } = target;
  if (target.raw !== rawPath || target.action !== action || absolutePath === undefined || target.behindLink !== undefined) return undefined;
  const followsName = rawPath.length > 1 && rawPath.endsWith("/");
  return followsName ? target.canonicalPath ?? absolutePath : resolvePath(absolutePath);
}

async function targetsBehindLinks(
  classification: ReturnType<typeof classifyShellCommand>,
  words: ReturnType<typeof extractCommandWords>,
  targets: readonly PathTarget[],
  { links, copies }: CallLinks,
  options: ShellPathOptions,
): Promise<readonly PathTarget[]> {
  if (links.length === 0 && copies.length === 0) return [];
  const follow = linkFollower(links, copies);
  const landings = landingKeys(classification);
  const carried = carriedCommandTexts(words.segments).flatMap((text) => extractCommandWords(text).segments);
  const onlyLinked = (raw: string) => {
    const users = carried.filter(({ invocation }) => [...invocation.words, ...invocation.redirects.map(({ target }) => target)].some(({ value }) => value === raw));
    return users.length > 0 && users.every(({ commandName }) => basename(commandName ?? "") === "ln");
  };
  const userOf = ({ segmentId, rawPath }: CommandPathAccess) => segmentId === CARRIED_SEGMENT_ID && !onlyLinked(rawPath) ? CARRIED_USER_ID : segmentId;
  const linkOf = (segmentId: number) => {
    const segment = words.segments.find((found) => found.segmentId === segmentId);
    return basename(segment?.commandName ?? "") === "ln" ? linkCall(segment?.argv.slice(1) ?? []) : undefined;
  };
  const replacesEntry = (segmentId: number) => {
    const call = linkOf(segmentId);
    return call !== undefined && (call.keepsLink || call.mode === "literal");
  };
  const found: PathTarget[] = [];
  const seen = new Set<string>();
  for (const target of targets) {
    const { raw, action, absolutePath } = target;
    if (absolutePath === undefined) continue;
    const accesses = classification.pathAccesses.filter((access) => access.rawPath === raw && access.action === action);
    const { behindLink, use } = linkTargetUse(target, accesses, { landings, replacesEntry, linkOf, userOf });
    for (const { place, doubt } of await follow.places(absolutePath, use)) {
      const placed = await placeBehindLink(target, { place, doubt }, behindLink, seen, options);
      if (placed) found.push(placed);
    }
  }
  return found;
}

async function placeBehindLink(target: PathTarget, { place, doubt }: { place: string; doubt: string | undefined }, behindLink: readonly number[], seen: Set<string>, options: ShellPathOptions): Promise<PathTarget | undefined> {
  const { raw, action } = target;
  const key = `${raw}\0${action ?? ""}\0${place}`;
  if (seen.has(key)) return undefined;
  seen.add(key);
  const placed = await normalizePolicyPath(place, options).then(pathTargetFromNormalizedPath, () => undefined);
  if (!placed) return undefined;
  return { ...target, ...placed, raw, fromEnteredFolder: true, behindLink, ...(doubt === undefined ? {} : { linkDoubt: doubt }) };
}

function linkTargetUse({ raw, action }: PathTarget, accesses: readonly CommandPathAccess[], context: {
  landings: ReadonlySet<string>;
  replacesEntry: (segmentId: number) => boolean;
  linkOf: (segmentId: number) => ReturnType<typeof linkCall> | undefined;
  userOf: (access: CommandPathAccess) => number;
}) {
  const { landings, replacesEntry, linkOf, userOf } = context;
  const asFolder = raw.endsWith("/");
  const removesEntry = action !== undefined && REMOVAL_ACTIONS.has(action) && !asFolder;
  const through = accesses.filter((access) => (!removesEntry || landings.has(`${access.segmentId}\0${access.rawPath}`)) && !replacesEntry(access.segmentId));
  const entering = through.filter(({ segmentId }) => linkOf(segmentId) === undefined);
  const fallback = through.length > 0 ? through : accesses;
  const behindLink = (entering.length > 0 ? entering : fallback).map(({ segmentId }) => segmentId);
  const use: LinkUse = { asFolder, ...(accesses.length === 0 ? {} : { users: through.map(userOf) }) };
  return { behindLink, use };
}

const UNREAD_PROGRAMS: ReadonlySet<string> = new Set([
  "make", "gmake", "cmake", "ninja", "bazel", "just", "task", "rake", "cargo", "go", "gradle", "gradlew", "mvn", "mvnw", "docker", "podman", "npx", "bunx", "pnpx",
  "composer", "pip", "pip3", "poetry", "uv", "pytest", "tox", "jest", "vitest", "rimraf", "del", "del-cli", "shx", "trash", "xargs",
]);
const GIT_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"]);
const GIT_WORK_TREE_COMMANDS: ReadonlySet<string> = new Set([
  "stash", "clean", "checkout", "switch", "reset", "restore", "pull", "merge", "rebase", "cherry-pick", "revert", "am", "apply", "worktree", "submodule", "bisect",
]);

function rewritesWorkTree(argv: readonly string[]): boolean {
  for (let index = 1; index < argv.length; index += 1) {
    const word = argv[index] ?? "";
    if (GIT_VALUE_OPTIONS.has(word)) index += 1;
    else if (!word.startsWith("-")) return GIT_WORK_TREE_COMMANDS.has(word);
  }
  return false;
}

async function reachedPaths(
  classification: ReturnType<typeof classifyShellCommand>,
  words: ReturnType<typeof extractCommandWords>,
  targets: readonly PathTarget[],
  named: readonly ShellArgument[],
  options: ShellPathOptions,
  made: CallLinks,
): Promise<ReachedPaths> {
  const extractionsOf = (command: ReturnType<typeof extractCommandWords>, carried: boolean) => command.segments.flatMap((segment) => {
    const call = archiveCall(basename(segment.commandName ?? "").toLowerCase(), segment.argv.slice(1));
    return call?.kind === "extract" ? [{ call, segmentId: carried ? CARRIED_SEGMENT_ID : segment.segmentId, folders: segmentFolders(command, segment.segmentId, options) }] : [];
  });
  const extractions = [
    ...extractionsOf(words, false),
    ...carriedCommandTexts(words.segments, words.idleWords).flatMap((carried) => extractionsOf(extractCommandWords(carried), true)),
  ];
  const copiedInto = landingKeys(classification);
  const wholeFolders = classification.pathAccesses.filter((access) => access.tree !== undefined ||
    (REMOVAL_ACTIONS.has(access.action) && !copiedInto.has(`${access.segmentId}\0${access.rawPath}`))).flatMap((access) => [
    ...targets.filter((target) => target.raw === access.rawPath && target.action === access.action && target.absolutePath !== undefined && (access.tree !== undefined || target.exists)),
    ...(SCRIPT_GLOB_CHARACTERS.test(access.rawPath)
      ? named.filter((argument) => argument.raw === access.rawPath && argument.exists && argument.absolutePath !== undefined).map((argument) => ({ ...argument, raw: argument.absolutePath ?? "", action: access.action }))
      : []),
  ].map((target) => ({ target, access })));
  if (extractions.length === 0 && wholeFolders.length === 0) return { reached: [], partialTrees: [], links: [] };

  const projectRoot = targets.find(({ projectRoot: root }) => root)?.projectRoot ?? await realpath(options.cwd).catch(() => options.cwd);
  const commandOf = (segmentId: number) => words.segments.find((segment) => segment.segmentId === segmentId)?.commandName ?? "";
  const base = options.baseDirectory ?? options.cwd;
  const budget: TreeBudget = { left: MAX_TREE_ENTRIES };
  const reached: PathTarget[] = [];
  const partialTrees: PathTarget[] = [];
  const links: MadeLink[] = [];
  const runsBefore = (other: number, segmentId: number) => other !== segmentId && (other < segmentId || other === CARRIED_SEGMENT_ID || segmentId === CARRIED_SEGMENT_ID);
  const changedBefore = (path: string, segmentId: number, makesLinks = false) => targets.some((target) =>
    target.absolutePath !== undefined && target.action !== undefined && CHANGE_ACTIONS.has(target.action) &&
    (isPathInside(target.absolutePath, path) || isPathInside(path, target.absolutePath)) &&
    classification.pathAccesses.some((access) => access.rawPath === target.raw && access.action === target.action && runsBefore(access.segmentId, segmentId) &&
      (target.behindLink === undefined || target.behindLink.includes(access.segmentId)) &&
      (!makesLinks || access.segmentId === CARRIED_SEGMENT_ID || commandOf(access.segmentId) === "ln")));
  const changedElsewhere = (path: string, segmentId: number) => changedBefore(path, segmentId);
  const madeByAnotherCommand = (folder: string, segmentId: number) => changedBefore(folder, segmentId, true);
  const follow = linkFollower(made.links, made.copies);
  const behindFor = (segmentId: number) => async (folder: string) => made.links.length === 0 && made.copies.length === 0
    ? [] : (await follow.places(folder, { users: [segmentId], asFolder: true })).map(({ place }) => place);
  const isFreshFor = (segmentId: number) => async (folder: string) => !(await holdsFiles(folder)) && !madeByAnotherCommand(folder, segmentId);

  const result = { reached, partialTrees, links };
  const context = { projectRoot, base, budget, homeDir: options.homeDir, changedElsewhere, behindFor, isFreshFor };
  await visitWholeFolders(wholeFolders, context, result);
  await visitExtractions(extractions, context, result);
  return result;
}

interface ReachedBuilder {
  readonly reached: PathTarget[];
  readonly partialTrees: PathTarget[];
  readonly links: MadeLink[];
}

interface ReachContext {
  readonly projectRoot: string;
  readonly base: string;
  readonly budget: TreeBudget;
  readonly homeDir: string | undefined;
  readonly changedElsewhere: (path: string, segmentId: number) => boolean;
  readonly behindFor: (segmentId: number) => (folder: string) => Promise<readonly string[]>;
  readonly isFreshFor: (segmentId: number) => (folder: string) => Promise<boolean>;
}

interface TreeVisit {
  readonly target: PathTarget;
  readonly access: CommandPathAccess;
}

async function visitWholeFolders(wholeFolders: readonly TreeVisit[], context: ReachContext, result: ReachedBuilder): Promise<void> {
  const walked = new Set<string>();
  for (const visit of wholeFolders) {
    const { target, access: { action, tree: plan } } = visit;
    const canonical = target.canonicalPath ?? target.absolutePath ?? "";
    if (plan?.kind === "mount" && isPathInside(context.projectRoot, canonical)) continue;
    const runsIn = startFolderOf(target, context.base);
    const destination = plan?.kind === "copy" ? plan.destination : "";
    const key = `${canonical}\0${action}\0${runsIn}\0${destination}`;
    if (walked.has(key)) continue;
    walked.add(key);
    await visitTreeWithCoverage(visit, canonical, runsIn, context, result);
  }
}

async function visitTreeWithCoverage(visit: TreeVisit, canonical: string, runsIn: string, context: ReachContext, result: ReachedBuilder): Promise<void> {
  try {
    await visitTree(visit, canonical, runsIn, context, result);
  } catch (error) {
    if (!(error instanceof TreeCoverageError)) throw error;
    if (!isPathInside(context.projectRoot, canonical)) result.partialTrees.push({ ...visit.target, action: visit.access.action });
  }
}

async function visitTree({ target, access }: TreeVisit, canonical: string, runsIn: string, context: ReachContext, result: ReachedBuilder): Promise<void> {
  const { action, tree: plan, segmentId } = access;
  const { homeDir, projectRoot, budget } = context;
  const behind = context.behindFor(segmentId);
  if (!target.exists || context.changedElsewhere(target.absolutePath ?? "", segmentId)) {
    if (plan?.kind === "copy" && action === "read") result.reached.push(...await unseenLandings(plan, target, runsIn, homeDir, behind));
    return;
  }
  const isFresh = context.isFreshFor(segmentId);
  if (plan && plan.kind !== "mount" && (!REMOVAL_ACTIONS.has(action) || !(await isFolder(canonical)))) {
    const copiesProject = plan.kind === "copy" && action === "read" && canonical === projectRoot;
    result.reached.push(...await expandReachedTree(plan, { ...target, action }, runsIn, homeDir, { budget, isFresh, behind }, copiesProject));
  } else if (await isFolder(canonical)) {
    await visitDirectory({ target, access, canonical, runsIn, context }, result);
  } else if (SCRIPT_GLOB_CHARACTERS.test(access.rawPath)) {
    result.reached.push(reachedTarget(canonical, action, projectRoot, true, false));
  }
}

async function expandReachedTree(
  plan: Parameters<typeof expandTreeAccess>[0], target: PathTarget, folder: string, homeDir: string | undefined,
  options: NonNullable<Parameters<typeof expandTreeAccess>[4]>, copiesProject: boolean,
): Promise<readonly PathTarget[]> {
  const targets = await expandTreeAccess(plan, target, folder, homeDir, options)
    .catch((error: unknown) => copiesProject && error instanceof TreeCoverageError ? [] : Promise.reject(error));
  if (!copiesProject) return targets;
  return targets.map((found) => found.action === "read" ? { ...found, wholeProject: true as const } : found);
}

async function visitDirectory(
  { target, access: { action, tree: plan, segmentId }, canonical, runsIn, context }: TreeVisit & { canonical: string; runsIn: string; context: ReachContext },
  result: ReachedBuilder,
): Promise<void> {
  const { budget, projectRoot, homeDir, behindFor, isFreshFor } = context;
  const walk = await walkTree(canonical, budget);
  const byPlace = plan && action === "read" ? { byPlace: true as const } : {};
  result.reached.push(...walk.entries.map(({ path }) => ({ ...reachedTarget(path, action, projectRoot, true), ...byPlace })));
  const behind = behindFor(segmentId);
  if (walk.complete && plan?.kind === "copy") {
    result.reached.push(...await copiedTargets(plan, target, walk.entries, runsIn, { homeDir, isFresh: isFreshFor(segmentId), behind }));
  } else if (!walk.complete) {
    const roots = plan?.kind === "copy" ? await copyDestinationRoots(plan, target, runsIn, homeDir, behind) ?? [] : [];
    result.partialTrees.push({ ...target, action }, ...roots.map((root) => reachedTarget(root, "write", projectRoot, false)));
  }
}

interface ExtractionVisit {
  readonly call: ArchiveCall;
  readonly segmentId: number;
  readonly folders: readonly string[];
}

async function visitExtractions(extractions: readonly ExtractionVisit[], context: ReachContext, result: ReachedBuilder): Promise<void> {
  const listings = new Map<string, Promise<ArchiveListing>>();
  const settle = pathSettler();
  for (const visit of extractions) {
    if (!canListExtraction(visit.call)) continue;
    for (const folder of visit.folders) await visitExtractionFolder(visit, folder, { listings, settle, context }, result);
  }
}

function canListExtraction(call: ArchiveCall): boolean {
  if (call.toStdout && (call.archive === undefined || call.unknown !== undefined)) return false;
  return call.folder === undefined || !/[$`]/u.test(call.folder);
}

async function visitExtractionFolder(
  { call, segmentId }: ExtractionVisit, folder: string,
  { listings, settle, context }: { listings: Map<string, Promise<ArchiveListing>>; settle: ReturnType<typeof pathSettler>; context: ReachContext },
  result: ReachedBuilder,
): Promise<void> {
  const landsIn = call.folder === undefined ? folder : resolvePath(folder, expandHome(call.folder, context.homeDir));
  const listing = await archiveListing(call, folder, context.homeDir, listings, (file) => context.changedElsewhere(file, segmentId));
  const led = await context.behindFor(segmentId)(landsIn);
  if (!("members" in listing)) return;
  const paths = extractedPaths(call, listing.members);
  const freshRootOf = freshRootFinder(settle, context.isFreshFor(segmentId));
  for (const place of [landsIn, ...led]) await recordExtraction(paths, place, segmentId, { settle, freshRootOf, projectRoot: context.projectRoot }, result);
}

async function recordExtraction(
  { writes, reads, links }: ReturnType<typeof extractedPaths>, place: string, segmentId: number,
  { settle, freshRootOf, projectRoot }: { settle: ReturnType<typeof pathSettler>; freshRootOf: ReturnType<typeof freshRootFinder>; projectRoot: string }, result: ReachedBuilder,
): Promise<void> {
  for (const { path, target } of links) {
    const link = resolvePath(place, path);
    result.links.push({ link, target: resolvePath(dirname(link), target), madeBy: segmentId });
  }
  for (const path of writes) {
    const { canonical, exists } = await settle(resolvePath(place, path));
    result.reached.push(landedTarget(canonical, projectRoot, exists, await freshRootOf(place, canonical)));
  }
  for (const path of reads) {
    const { canonical, exists } = await settle(resolvePath(place, path));
    result.reached.push(reachedTarget(canonical, "read", projectRoot, exists, false));
  }
}

const CARRIED_SEGMENT_ID = -1;
const CARRIED_USER_ID = -2;

async function archiveListing(
  call: ArchiveCall,
  folder: string,
  homeDir: string | undefined,
  listings: Map<string, Promise<ArchiveListing>>,
  changes: (file: string) => boolean,
): Promise<ArchiveListing> {
  if (call.unknown !== undefined) return { unknown: call.unknown };
  if (call.archive === undefined) return { unknown: "it comes from another command" };
  const read = (path: string) => {
    const known = listings.get(path) ?? listArchive(path);
    listings.set(path, known);
    return known;
  };
  const named = expandHome(call.archive, homeDir);
  if (SCRIPT_GLOB_CHARACTERS.test(named)) {
    const files = (await expandGlob(named, folder, 16)).map((match) => resolvePath(folder, match));
    if (files.length === 0 || files.length > 8 || files.some(changes)) return { unknown: "the call names it with a pattern GuardMe cannot follow yet" };
    const lists = await Promise.all(files.map(read));
    return lists.find((list) => "unknown" in list) ?? { members: lists.flatMap((list) => "members" in list ? list.members : []) };
  }
  const file = resolvePath(folder, named);
  if (changes(file)) return { unknown: "this call writes it first" };
  const listing = await read(file);
  return "unknown" in listing && !file.toLowerCase().endsWith(".zip") && !(await stat(file).then(() => true, () => false)) ? read(`${file}.zip`) : listing;
}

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
  const marked = { ...target, recursiveSearch: true, searchIncludesHidden: root.includesHidden, ...(root.reads ? { reads: root.reads } : {}) };
  const protectedRoot = [target.raw, target.absolutePath, target.canonicalPath].some((path) => path !== undefined && isProcessEnvironmentSearchRoot(path));
  const descendants = target.isInsideProject || protectedRoot ? [] : await protectedSearchDescendantTargets(target, root);
  return { target: marked, descendants };
}

async function protectedSearchDescendantTargets(target: PathTarget, { reads, skipsIgnored }: RecursiveSearchRoot): Promise<readonly PathTarget[]> {
  if (!target.exists || !target.canonicalPath) {
    return [];
  }
  const rootPath = target.canonicalPath;
  const found = await protectedMutationDescendantPaths(rootPath, (path) => secretNaming(path, true) === "secret");
  const reached = found.filter((childPath) => {
    const name = basename(childPath);
    const below = toPosixPath(relativePath(rootPath, childPath));
    const isReached = credentialFolder(name) === undefined ? reads?.file(below) : reads?.folder(below);
    return (isProtectedDiscoveryEntry(name) || secretNaming(below, true) === "secret") && isReached !== false;
  });
  const ignored = skipsIgnored && reached.length > 0 ? await gitIgnoredPaths(rootPath, reached) : new Set<string>();
  return reached
    .filter((childPath) => !ignored.has(childPath))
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
  if (!target.exists || !target.canonicalPath || (target.isInsideProject && toPosixPath(target.canonicalPath).split("/").includes("node_modules"))) {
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
      bulk: true,
    });
  }
  return protectedTargets;
}

function protectedShellDiscoveryTargets(segments: readonly ExecutableCommandSegment[]): readonly PathTarget[] {
  const protectedTargets: PathTarget[] = [];
  for (const segment of segments) {
    if (basename(segment.argv[0] ?? "").toLowerCase() !== "find") {
      continue;
    }
    const args = segment.argv.slice(1);
    const pattern = findNames(args).wanted.map((index) => args[index] ?? "").find(isCredentialLikeDiscoveryPattern);
    if (pattern && !segment.matchedPatterns.includes("credential-literal")) {
      protectedTargets.push({ kind: "path", raw: pattern, discovery: true, action: segment.action, ...(segment.namesStay && findOnlyLists(args) ? { nameSearch: true as const } : {}) });
    }
  }
  return protectedTargets;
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

async function protectedMutationDescendantPaths(directoryPath: string, isNamed: (relativePath: string) => boolean = () => false): Promise<readonly string[]> {
  const scan: ProtectedMutationScan = {
    root: directoryPath,
    isNamed,
    protectedPaths: [],
    queue: [{ path: directoryPath, depth: 0 }],
    scannedEntries: 0,
  };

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
  readonly root: string;
  readonly isNamed: (relativePath: string) => boolean;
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
  const isProtected = isProtectedMutationEntry(entry.name) || (current.depth === 0 && entry.name === ".pi" && entry.isDirectory());
  if (isProtected || (!entry.isDirectory() && scan.isNamed(toPosixPath(relativePath(scan.root, childPath))))) {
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
    lower === ".azure"
  );
}

function isCredentialLikeDiscoveryPattern(pattern: string): boolean {
  const lower = pattern.toLowerCase();
  const basename = lower.replaceAll("\\", "/").split("/").pop() ?? lower;
  return (
    isProtectedDiscoveryEntry(basename) ||
    containsCredentialKeyword(basename) ||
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
  linkEntries?: ReadonlySet<string>,
): Promise<{ readonly targets: readonly PathTarget[] } | { readonly error: string; readonly permissionDenied?: true }> {
  const targets: PolicyTarget[] = [];
  for (const pathValue of pathValues) {
    try {
      const normalized = await normalizePolicyPath(pathValue, {
        cwd, shellExpansion, ...(homeDir ? { homeDir } : {}), ...(baseDirectory ? { baseDirectory } : {}), ...(linkEntries?.has(pathValue) ? { brokenLinkEntry: true } : {}),
      });
      if (piTool && !(await agreesWithPiPath(normalized, piTool === "read"))) {
        return { error: "GuardMe could not verify the Pi tool destination agrees with the checked path. Blocking by default." };
      }
      targets.push(await withNamedContents(pathTargetFromNormalizedPath(normalized)));
    } catch (error) {
      return { error: pathResolutionFailure(error), ...(isPathPermissionError(error) ? { permissionDenied: true } : {}) };
    }
  }
  return { targets: targets.filter((target): target is PathTarget => target.kind === "path") };
}

async function withNamedContents(target: PathTarget): Promise<PathTarget> {
  const { raw, canonicalPath, exists } = target;
  const named = LOOP_NAME.test(raw) ? target.projectRelativePath ?? canonicalPath ?? raw : namedPart(raw, target);
  LOOP_NAME.lastIndex = 0;
  if (!exists || canonicalPath === undefined || !(containsCredentialKeyword(named) || containsCredentialKeyword(basename(canonicalPath))) || !(await isFolder(canonicalPath))) return target;
  return { ...target, contents: await namingOfContents(canonicalPath, named) };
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

function pathResolutionFailure(error: unknown): string {
  return `GuardMe could not safely resolve one or more tool paths (${formatPathResolutionError(error)}). Blocking by default.`;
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
