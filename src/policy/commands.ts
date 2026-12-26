import { basename, dirname, isAbsolute, join } from "node:path";

import { archiveCall, type ArchiveCall } from "./archive-contents.ts";
import { commandCapability, type CapabilityVerdict } from "./capabilities.ts";
import { readAwkPrograms } from "./awk-program.ts";
import { carriedCommands, spellArgument } from "./exec-carriers.ts";
import type { PolicyAction, RiskLevel } from "./action.ts";
import { onlyCounts, takesFileNames } from "./counted-files.ts";
import { curlFileAccess } from "./curl.ts";
import { commandArguments, overwritingPush, ruleSpellings } from "./global-options.ts";
import { type LiteralUse, runsCloudCli, secretUse } from "./code-words.ts";
import { credentialScanArgs, isGrepRecursiveFlag, splitGrepArgs } from "./grep-args.ts";
import { findNames, findOnlyLists, handsNamesOn, withoutNameWords } from "./name-words.ts";
import { prepareShellHeredocs, type HeredocInput, type PreparedHeredocs } from "./heredocs.ts";
import { readSedCall, type SedCall } from "./sed-script.ts";
import { credentialFolder, isProtectedEnvFileSegment, namesOtherFolder, secretNaming } from "./sensitive-paths.ts";
import { stripTrailingSlashes } from "./text-utils.ts";
import { copyCall, isNamedByValue, rsyncCall, utilityEffects, type TreePlan, type UtilityAccess } from "./utility-access.ts";
import { isAsciiDigit, isAsciiLetter, isShellIdentifier } from "./shell-identifiers.ts";
import { programTexts, variableTexts } from "./variable-programs.ts";
import { PROJECT_BIN_PATH_ASSIGNMENT, execProgramIndex, readRedirectOperator, redirectEffect, splitInvocation, stdinBinding, type InvocationWords, type Redirect, type ShellWord } from "./shell-words.ts";

export type CommandClassificationKind =
  | "hard-denied"
  | "dangerous"
  | "read"
  | "list"
  | "write"
  | "edit"
  | "delete"
  | "move"
  | "rename"
  | "shell"
  | "ambiguous";

interface PathEffect {
  readonly rawPath: string;
  readonly action: PolicyAction;
  readonly existenceOnly?: boolean;
  readonly directoryChange?: boolean;
  readonly fileRedirect?: true;
  readonly unresolvedRedirect?: boolean;
  readonly tree?: TreePlan;
  readonly byVariable?: true;
}

export interface CommandPathAccess extends PathEffect {
  readonly segmentId: number;
  readonly accessId: number;
}

type InspectionError = "syntax" | "source" | "limit";
type ChildInputKind = "arguments" | "destination";

export interface CommandClassification {
  readonly rawCommand: string;
  readonly normalizedCommand: string;
  readonly kind: CommandClassificationKind;
  readonly primaryAction: PolicyAction;
  readonly actions: readonly PolicyAction[];
  readonly risk: RiskLevel;
  readonly commandName?: string;
  readonly hardDenied: boolean;
  readonly dangerous: boolean;
  readonly requiresUserDecision: boolean;
  readonly reason: string;
  readonly matchedPatterns: readonly string[];
  readonly targetPaths: readonly string[];
  readonly pathAccesses: readonly CommandPathAccess[];
  readonly credentialAccess: boolean;
  readonly indirectFileReview?: string;
  readonly review?: { readonly mode: "once"; readonly reason: string; readonly checksVisibleCode?: true; readonly needsPerson?: true };
  readonly inspectionError?: InspectionError;
  readonly uncheckedRuntimeOperands?: true | "counted";
  readonly listsEnvironment?: true;
  readonly unresolvedChildren?: readonly { readonly segmentId: number; readonly kind: ChildInputKind }[];
}

export interface LocalScriptExecution {
  readonly segmentId: number;
  readonly rawPath: string;
  readonly invocation: string;
  readonly shellHint: boolean;
  readonly via: "direct" | "shell-wrapper";
}

export interface PackageScriptExecution {
  readonly segmentId: number;
  readonly rawPath: string;
  readonly invocation: string;
  readonly packageManager: "npm" | "pnpm" | "yarn" | "bun" | "node";
  readonly scriptName: string;
  readonly changesDirectory?: true;
}

export type CommandSegmentSourceKind =
  | "top-level"
  | "pipeline"
  | "shell-wrapper"
  | "wrapper"
  | "substitution"
  | "process-substitution"
  | "backtick-substitution"
  | "find-exec"
  | "package-runner";

export interface ExecutableCommandSegment {
  readonly segmentId: number;
  readonly originalText: string;
  readonly normalizedText: string;
  readonly commandName?: string;
  readonly action: PolicyAction;
  readonly actions: readonly PolicyAction[];
  readonly risk: RiskLevel;
  readonly sourceKind: CommandSegmentSourceKind;
  readonly piped?: true;
  readonly chained?: true;
  readonly inOrder?: true;
  readonly afterAnd?: true;
  readonly namesStay?: true;
  readonly matchedPatterns: readonly string[];
  readonly targetPaths: readonly string[];
  readonly hardDenied: boolean;
  readonly dangerous: boolean;
  readonly requiresUserDecision: boolean;
  readonly reason: string;
  readonly credentialAccess: boolean;
  readonly classification: CommandClassification;
  readonly matchCandidates: readonly string[];
  readonly allowCandidates: readonly string[];
  readonly wildcardOnlyCandidate?: string;
  readonly redirectOnlyDanger?: true;
  readonly invocation: InvocationWords;
  readonly effectiveWords: readonly ShellWord[];
  readonly prefixPositions: readonly number[];
  readonly argv: readonly string[];
  readonly directExecutable: boolean;
  readonly programSource: ProgramSource;
  readonly runnerInterpreter?: RunnerInterpreterInvocation;
  readonly programInspected: boolean;
}

interface PathOperand {
  readonly rawPath: string;
  readonly word?: ShellWord | null;
}

type UnownedPathEffect = PathEffect & Pick<PathOperand, "word">;
type UnownedClassification = Omit<CommandClassification, "pathAccesses"> & { readonly pathAccesses: readonly UnownedPathEffect[] };

interface SegmentClassification extends CommandClassification {
  readonly priority: number;
}

type ShellQuote = "\"" | "'";

interface ShellSubcommand {
  readonly command: string;
  readonly start: number;
  readonly end: number;
  readonly syntax: "command substitution" | "process substitution" | "backtick substitution";
}

type RuntimeOperand = "stdin" | { readonly findRoots: readonly string[] };
type RuntimeArguments = "append" | "append-one" | "replacement" | "unresolved";
type ProgramWord = ShellWord & { readonly singleWord?: true; readonly runtimeOperand?: RuntimeOperand };
type SubstitutionSpan = Pick<ShellSubcommand, "start" | "end">;
type ShellLexeme = ProgramWord & {
  readonly syntax?: true;
  readonly arithmeticCarrier?: true;
  readonly substitutionSpans?: readonly SubstitutionSpan[];
  readonly startsFunction?: true;
};

interface ShellTokenizerState {
  readonly tokens: ShellLexeme[];
  readonly subcommands: ShellSubcommand[];
  current: string;
  start?: number;
  dynamic: boolean;
  otherExpansion?: true;
  substitutionSpans?: SubstitutionSpan[];
  uncertainWordBoundary?: true;
  processSubstitutionEnd?: number;
  groupPattern?: true;
  patternStart?: number;
  groups: number;
  conditional?: boolean;
  negated: number;
  readonly braces: (ShellQuote | undefined)[];
  braceStart?: number;
  quoteEnd?: number;
  readonly nesting: number;
  quotedWord?: boolean;
  quote?: ShellQuote;
  ansiCQuote: boolean;
  index: number;
  error?: string;
}

interface LexicalSegment {
  readonly tokens: readonly ShellLexeme[];
  readonly piped: boolean;
  readonly chained?: true;
  readonly inOrder?: true;
  readonly afterAnd?: true;
  readonly expandedFunction?: readonly ShellWord[];
  readonly namesStay?: boolean;
}

type SourceInspector = (kind: "shell" | "inline" | "stdin", text: string) => void;

interface EnvironmentSplit {
  readonly program: string;
  readonly following: readonly ShellWord[];
  readonly dynamic: boolean;
}

interface UnwrappedExecutable {
  readonly index?: number;
  readonly innerCommand?: EnvironmentSplit;
  readonly selectionError?: string;
  readonly prefixPositions: readonly number[];
}

interface ClassificationOptions {
  readonly rawCommand: string;
  readonly kind: CommandClassificationKind;
  readonly primaryAction: PolicyAction;
  readonly risk: RiskLevel;
  readonly reason: string;
  readonly matchedPatterns: readonly string[];
  readonly targetPaths: readonly string[];
  readonly hardDenied: boolean;
  readonly dangerous: boolean;
  readonly requiresUserDecision: boolean;
  readonly credentialAccess?: boolean;
  readonly indirectFileReview?: string;
  readonly pathAccesses?: readonly UnownedPathEffect[];
}

interface SegmentClassificationContext {
  readonly rawCommand: string;
  readonly commandName?: string;
  readonly args: readonly string[];
  readonly inspectedCode: readonly string[];
  readonly operands: readonly PathOperand[];
  readonly inputRedirectionTargets: readonly string[];
  readonly targetPaths: readonly string[];
  readonly credentialAccess: boolean;
  readonly runtimeCopyDestination: boolean;
  readonly credentialLiteralAccess: boolean;
  readonly credentialLiteral?: string;
  readonly onlyListsNames: boolean;
  readonly namesCredential: boolean;
  readonly cloudCliLiteralAccess: boolean;
  readonly envDumpLiteralAccess: boolean;
  readonly environmentFileLiteralAccess: boolean;
  readonly capability?: CapabilityVerdict;
  readonly sed?: SedCall;
}

interface ExecutableSegmentClassificationContext extends SegmentClassificationContext {
  readonly commandName: string;
}

type SegmentClassificationOptions = Omit<ClassificationOptions, "rawCommand" | "targetPaths"> & {
  readonly targetPaths?: readonly string[];
};

export const UNRESOLVED_REDIRECT_REASON = "GuardMe could not safely resolve a shell redirect filename; write the path literally.";
const DYNAMIC_EXECUTABLE_REASON = "Shell-expanded command names need approval because GuardMe cannot safely classify the executable.";

const CLOUD_CLI_COMMANDS = new Set(["aws", "az", "gcloud"]);
const ENV_DUMP_INLINE_CODE_MARKERS = ["process.env", "os.environ", "import.meta.env"] as const;
const READ_COMMANDS = new Set(["cat", "less", "more", "head", "tail"]);
const GREP_COMMANDS = new Set(["grep", "ggrep", "rg"]);
const ADDITIONAL_READ_COMMANDS = new Set(["awk", "base64", "md5sum", "od", "readlink", "sed", "sha1sum", "sha256sum", "sha512sum", "shasum", "strings", "wc", "xxd"]);
const LIST_COMMANDS = new Set(["ls", "find", "tree", "cd"]);
const COPY_COMMANDS = new Set(["cp", "install"]);
const ARCHIVE_COMMANDS = new Set(["7z", "bunzip2", "bzip2", "gunzip", "gzip", "tar", "unxz", "xz", "zip"]);
const WRITE_COMMANDS = new Set(["mkdir", "touch"]);
const METADATA_EDIT_COMMANDS = new Set(["chgrp", "chmod", "chown"]);
const PATH_MUTATION_COMMANDS = new Set(["rm", "rmdir", "mv", "rename", "rsync"]);
const FIND_EXEC_OPTIONS = new Set(["-exec", "-execdir", "-ok", "-okdir"]);
const DISKUTIL_HARD_DENIED_SUBCOMMANDS = new Set(["erasedisk", "partitiondisk", "zerodisk"]);
const TEST_COMMANDS = new Set(["test", "[", "[["]);
const PREFIX_WRAPPERS = new Set(["command", "builtin", "noglob", "nohup", "setsid", "sudo", "doas"]);

function isPrefixWrapper(tokens: readonly string[], index: number): boolean {
  const commandName = basename(tokens[index] ?? "").toLowerCase();
  if (!PREFIX_WRAPPERS.has(commandName)) return false;
  if (commandName !== "command") return true;
  for (const token of tokens.slice(index + 1)) {
    if (!token.startsWith("-") || token === "-" || token === "--") break;
    if (/[vV]/.test(token)) return false;
  }
  return true;
}
const INLINE_CODE_INTERPRETERS = new Set(["node", "perl", "php", "python", "python2", "python3", "ruby"]);
const SHELL_LEADING_CONTROL_WORDS = new Set(["!", "(", "{", "if", "then", "do", "else", "elif", "while", "until", "for", "select", "case"]);
const LOOP_HEADER_CONTROL_WORDS = new Set(["for", "select", "case"]);
const CASE_BRANCH_ENDS: ReadonlySet<string> = new Set([";;", ";&", ";;&"]);
const SHELL_HARD_SEGMENT_BOUNDARY_TOKENS = new Set([";", "&&", "||", "|", "|&", "&", ";;", ";&", ";;&"]);
const SHELL_COMMAND_POSITION_BOUNDARY_TOKENS = new Set(["(", "{", "then", "do", "else", "elif", "fi", "done", "esac"]);
const SHELL_CLOSING_SEGMENT_BOUNDARY_TOKENS = new Set([")", "}"]);
const ANSI_C_SIMPLE_ESCAPES: Readonly<Record<string, string>> = {
  a: "\x07",
  b: "\b",
  e: "\x1b",
  E: "\x1b",
  f: "\f",
  n: "\n",
  r: "\r",
  t: "\t",
  v: "\v",
  "\\": "\\",
  "'": "'",
  '"': '"',
  "?": "?",
};
const DYNAMIC_EXECUTABLE_NAME_CHARS = new Set(["$", "`", "*", "?", "[", "]", "{", "}"]);
const LOCAL_SCRIPT_EXTENSIONS = new Set([".sh", ".bash", ".zsh", ".command", ".ksh"]);
const PRIVATE_KEY_FILE_NAMES = new Set(["id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"]);
const CREDENTIAL_LITERAL_MARKERS = [
  ".npmrc",
  ".pypirc",
  ".netrc",
  ".ssh",
  "id_rsa",
  "id_dsa",
  "id_ecdsa",
  "id_ed25519",
  ".gnupg",
  ".1password",
  ".aws",
  ".azure",
  ".config/gcloud",
  ".docker/config.json",
  ".config/gh/",
  ".git-credentials",
  ".kube/config",
  "library/keychains",
  ".password-store",
  ".vault-token",
] as const;

export function classifyShellCommand(command: string, onInspect?: SourceInspector): CommandClassification {
  const idleWords: ShellWord[] = [];
  const { classification, segments } = analyzeShellCommand(command, 0, "top-level", { nextSegmentId: 0, idleWords }, onInspect);
  return withCarriedCommands(withPathsFromVariables(classification, segments, idleWords), segments, idleWords);
}

export function commandRuleMatchCandidates(command: string): readonly string[] {
  const { segments, idleWords } = extractCommandWords(command);
  const carried = carriedTexts(segments, idleWords).flatMap(({ text }) => [text, ...extractExecutableCommandSegments(text).flatMap((segment) => segment.matchCandidates)]);
  return uniqueStrings([command.trim(), ...segments.flatMap((segment) => segment.matchCandidates), ...carried]).filter(Boolean);
}

const MAX_CARRIED_DEPTH = 3;

export interface CarriedCommand {
  readonly text: string;
  readonly segmentId: number;
  readonly fromVariable?: true;
}

function spellWord({ value, dynamic }: ShellWord): string {
  if (!dynamic) return spellArgument(value);
  if (!/[\s"'\\]/u.test(value)) return value;
  const escaped = value.replace(/["\\]/gu, String.raw`\$&`);
  return `"${escaped}"`;
}

const prefixValues = ({ invocation, effectiveWords }: ExecutableCommandSegment) => {
  const start = effectiveWords[0] ? invocation.words.indexOf(effectiveWords[0]) : -1;
  return invocation.words.slice(0, Math.max(start, 0)).map(({ value }) => value);
};

function carriedTexts(segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[], depth = 0): readonly CarriedCommand[] {
  if (depth >= MAX_CARRIED_DEPTH) return [];
  const seen = new Set<string>();
  const set = carriedCommands([], idleWords.map(({ value }) => value)).map((text) => ({ text, segmentId: CARRIED_SEGMENT }));
  const handed = [...set, ...segments.flatMap((segment) => {
    const { argv, effectiveWords, commandName, segmentId } = segment;
    const fromScript = commandName === "sed" ? sedCallOf(effectiveWords.slice(1)).commands : [];
    const spelled = effectiveWords.length === argv.length ? effectiveWords.map(spellWord) : argv.map(spellArgument);
    return [...carriedCommands(argv, prefixValues(segment), spelled), ...fromScript].map((text) => ({ text, segmentId }));
  })];
  const fromVariables = programTexts(segments, idleWords, handed).map((found) => ({ ...found, fromVariable: true as const }));
  const own: readonly CarriedCommand[] = [...handed, ...fromVariables].filter(({ text, segmentId }) => !seen.has(`${segmentId}\0${text}`) && seen.add(`${segmentId}\0${text}`));
  return [...own, ...own.flatMap(({ text, segmentId, fromVariable }) => {
    const idle: ShellWord[] = [];
    const nested = analyzeShellCommand(text, 0, "top-level", { nextSegmentId: 0, idleWords: idle }).segments;
    return carriedTexts(nested, idle, depth + 1).map((found) => ({ ...found, segmentId, ...(fromVariable ? { fromVariable } : {}) }));
  })];
}

const PLAIN_PROJECT_PATTERN = /^(?![~/])(?!(?:.*\/)?\.)(?=.*[*?[])/u;

function withCarriedCommands(classified: CommandClassification, segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[]): CommandClassification {
  if (classified.hardDenied) return classified;
  let result = classified;
  for (const { text, fromVariable } of carriedTexts(segments, idleWords)) {
    const { classification: child } = analyzeShellCommand(text, 0, "top-level", { nextSegmentId: 0 });
    if (child.hardDenied && !child.inspectionError) {
      const { review: _review, ...base } = result;
      return {
        ...base, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, requiresUserDecision: false,
        credentialAccess: base.credentialAccess || child.credentialAccess,
        reason: `${fromVariable ? "A variable or a substitution of this call names the command" : "This call hands a command to another program to run"}, and that command is refused: ${child.reason}`,
        matchedPatterns: ["carried-command"],
      };
    }
    if (child.listsEnvironment && !result.listsEnvironment) result = { ...result, listsEnvironment: true };
    const named = child.pathAccesses.filter(({ rawPath, unresolvedRedirect }) => !unresolvedRedirect && rawPath !== "" && !/[$`]/u.test(rawPath) && !PLAIN_PROJECT_PATTERN.test(rawPath));
    if (named.length > 0) {
      const offset = result.pathAccesses.length;
      result = {
        ...result,
        targetPaths: uniqueStrings([...result.targetPaths, ...named.map(({ rawPath }) => rawPath)]),
        actions: uniquePolicyActions([...result.actions, ...named.map(({ action }) => action)]),
        pathAccesses: [...result.pathAccesses, ...named.map((access, index) => ({ ...access, segmentId: CARRIED_SEGMENT, accessId: offset + index }))],
      };
    }
  }
  return result;
}

const CARRIED_SEGMENT = -1;
const CHANGES_BY_NAME: ReadonlySet<string> = new Set(["ln", "git"]);
const FILE_CHANGES: ReadonlySet<PolicyAction> = new Set(["write", "edit", "delete", "move", "rename"]);

function withPathsFromVariables(classified: CommandClassification, segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[]): CommandClassification {
  const isUnread = (text: string) => /[$`]/u.test(text);
  const destinationOf = ({ tree }: PathEffect) => tree?.kind === "copy" ? tree.destination : "";
  const open = classified.pathAccesses.filter((access) => ((FILE_CHANGES.has(access.action) || destinationOf(access) !== "") && isUnread(access.rawPath)) || isUnread(destinationOf(access)));
  const calls = segments.filter(({ commandName = "", effectiveWords }) => CHANGES_BY_NAME.has(commandName) && effectiveWords.slice(1).some(({ value }) => isUnread(value)));
  if (classified.hardDenied || open.length + calls.length === 0) return classified;
  const textsOf = variableTexts(segments, idleWords);
  const named = (text: string) => isUnread(text) ? textsOf(text).filter((found) => !PLAIN_PROJECT_PATTERN.test(found)) : [text];
  const found: CommandPathAccess[] = open.flatMap(({ unresolvedRedirect, ...access }) => named(access.rawPath).flatMap((rawPath) => named(destinationOf(access)).map((destination) => ({
    ...access, rawPath, ...(FILE_CHANGES.has(access.action) ? {} : { existenceOnly: true }), ...(unresolvedRedirect && isUnread(rawPath) ? { unresolvedRedirect } : {}), ...(access.tree?.kind === "copy" ? { tree: { ...access.tree, destination } } : {}),
  }))));
  for (const { commandName = "", effectiveWords, segmentId } of calls) {
    const typed = effectiveWords.slice(1).map(({ value }) => value);
    const known = new Set(utilityEffects(commandName, typed)?.map(({ rawPath }) => rawPath));
    const choices = typed.map((word) => {
      const texts = isUnread(word) ? textsOf(word) : [];
      return texts.length > 0 ? texts : [word];
    });
    for (let turn = 0; turn < Math.max(...choices.map((texts) => texts.length)); turn += 1) {
      const effects = utilityEffects(commandName, choices.map((texts) => texts[turn % texts.length] ?? "")) ?? [];
      found.push(...effects.filter(({ rawPath, action }) => FILE_CHANGES.has(action) && !known.has(rawPath)).map((effect) => ({ ...effect, segmentId, accessId: 0 })));
    }
  }
  if (found.length === 0) return classified;
  const offset = classified.pathAccesses.length;
  return {
    ...classified,
    targetPaths: uniqueStrings([...classified.targetPaths, ...found.flatMap(({ rawPath, unresolvedRedirect }) => unresolvedRedirect ? [] : [rawPath])]),
    pathAccesses: [...classified.pathAccesses, ...found.map((access, index) => ({ ...access, byVariable: true as const, accessId: offset + index }))],
  };
}

export function carriedCommandTexts(segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[] = []): readonly string[] {
  return uniqueStrings(carriedTexts(segments, idleWords).map(({ text }) => text));
}

export function carriedCommandsOf({ segments, idleWords }: CommandWords): readonly CarriedCommand[] {
  return carriedTexts(segments, idleWords);
}

export function commandSegmentRuleMatchCandidates(command: string): readonly string[] {
  const segments = extractExecutableCommandSegments(command);
  const [segment] = segments;
  if (!segment || segments.length !== 1 || segment.originalText !== command.trim()) return [command.trim()];
  return segment.allowCandidates;
}

export function withoutOutputRedirections(command: string): string {
  const parsed = parseShell(command);
  if ("error" in parsed || parsed.hasDocuments || parsed.segments.length !== 1) return command.trim();
  const segment = parsed.segments[0];
  return segment ? outputGrantSpelling(command, segment) ?? command.trim() : command.trim();
}

export function commandHasMultipleShellSegments(command: string): boolean {
  const parsed = parseShell(command);
  return "error" in parsed || parsed.segments.length > 1;
}

export function extractExecutableCommandSegments(command: string): readonly ExecutableCommandSegment[] {
  return analyzeShellCommand(command, 0, "top-level", { nextSegmentId: 0 }).segments;
}

export interface CommandWords {
  readonly segments: readonly ExecutableCommandSegment[];
  readonly idleWords: readonly ShellWord[];
}

export function extractCommandWords(command: string): CommandWords {
  const idleWords: ShellWord[] = [];
  const { segments } = analyzeShellCommand(command, 0, "top-level", { nextSegmentId: 0, idleWords });
  return { segments, idleWords };
}

export function callWords({ segments, idleWords }: CommandWords): readonly ShellWord[] {
  return [...idleWords, ...segments.flatMap(({ invocation }) => [...invocation.words, ...invocation.redirects.map(({ target }) => target)])];
}

export function nativeExecutableCandidate(segment: ExecutableCommandSegment): string | undefined {
  return segment.directExecutable && (segment.sourceKind === "top-level" || segment.sourceKind === "pipeline") ? segment.argv[0] : undefined;
}

export function detectLocalScriptExecutions(command: string, nativeExecutables: readonly string[] = []): readonly LocalScriptExecution[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    const execution = localScriptExecutionFromSegment(segment);
    if (!execution) return [];
    if (execution.via === "direct" && nativeExecutableCandidate(segment) === execution.rawPath && nativeExecutables.includes(execution.rawPath)) return [];
    return [execution];
  });
}

export function detectPackageScriptExecutions(command: string): readonly PackageScriptExecution[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    const execution = packageScriptExecutionFromSegment(segment);
    return execution ? [execution] : [];
  });
}

export function detectSedScriptFiles(command: string): readonly LocalScriptExecution[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    if (segment.commandName !== "sed") return [];
    const { files, sandbox } = sedCallOf(segment.effectiveWords.slice(1));
    return sandbox ? [] : files.map((rawPath) => ({ segmentId: segment.segmentId, rawPath, invocation: segment.normalizedText, shellHint: false, via: "direct" as const }));
  });
}

const AWK_NAMES: ReadonlySet<string | undefined> = new Set(["awk", "gawk", "mawk", "nawk"]);

export function detectAwkProgramFiles(command: string): readonly LocalScriptExecution[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    if (!AWK_NAMES.has(segment.commandName)) return [];
    return uniqueStrings(readAwkPrograms(segment.argv.slice(1)).includes).filter(Boolean)
      .map((rawPath) => ({ segmentId: segment.segmentId, rawPath, invocation: segment.normalizedText, shellHint: false, via: "direct" as const }));
  });
}

export function runsCodeFromInput(command: string): boolean {
  return extractExecutableCommandSegments(command).some((segment) => segment.programSource.kind === "stdin");
}

export function segmentRunsCodeFromInput(segmentText: string, command: string): boolean {
  return extractExecutableCommandSegments(command).some((segment) => segment.programSource.kind === "stdin" &&
    (segment.originalText.trim() === segmentText.trim() || segment.normalizedText === segmentText.trim()));
}

interface ProjectedSegment extends LexicalSegment {
  readonly invocation: InvocationWords;
  readonly stdinRedirects?: readonly Redirect[];
  readonly inheritedLiteralStdin?: boolean;
  readonly effectiveWords: readonly ShellWord[];
  readonly argv: readonly string[];
  readonly innerCommand?: EnvironmentSplit;
  readonly selectionError?: string;
  readonly prefixPositions: readonly number[];
  readonly directExecutable: boolean;
  readonly programSource: ProgramSource;
  readonly runnerInterpreter: RunnerInterpreterInvocation | undefined;
  readonly originalText: string;
  readonly originalStart: number;
  readonly hasDocument: boolean;
  readonly uncertainExecutable: boolean;
}

interface ParsedShell {
  readonly segments: readonly ProjectedSegment[];
  readonly definitions: ShellFunctionDefinitions;
  readonly documents: readonly HeredocInput[];
  readonly subcommands: readonly ShellSubcommand[];
  readonly hasDocuments: boolean;
  readonly doubt?: string;
  readonly projectionText: string;
  readonly unresolvedTail?: true;
}

function parseShell(command: string, tail: readonly ShellWord[] = []): ParsedShell | { readonly error: string } {
  const documents: HeredocInput[] = [];
  const prepared = prepareShellHeredocs(command, (doc) => documents.push(doc));
  if (prepared.error) return { error: prepared.error };
  const lexed = lexShellCommand(command, { bodies: prepared.bodies, inputs: documents });
  if ("error" in lexed) return lexed;
  if (hasIncompleteConnector(withoutCasePatterns(lexed.tokens))) return { error: "Incomplete shell command list or pipeline." };
  const definitions = stripFunctionDefinitionHeaders(withoutCasePatterns(lexed.tokens));
  const lexical = segmentsWithFunctionCallsExpanded(definitions);
  const { projectionText, units, unresolvedTail } = appendInvocationWords(command, lexical, tail);
  const segments: ProjectedSegment[] = [];
  for (const unit of units) {
    const projected = projectSegment(projectionText, unit, prepared.ranges ?? []);
    if ("error" in projected) return projected;
    segments.push(projected);
  }
  const namesStay = !segments.some(({ argv, piped, expandedFunction }) => expandedFunction !== undefined || (argv.length > 0 && handsNamesOn(basename(argv[0] ?? "").toLowerCase(), piped)));
  return { segments: segments.map((segment) => ({ ...segment, namesStay })), definitions, documents, subcommands: lexed.subcommands, hasDocuments: documents.length > 0, doubt: prepared.doubt, projectionText, unresolvedTail };
}

function appendInvocationWords(command: string, units: readonly LexicalSegment[], tail: readonly ShellWord[]): {
  readonly projectionText: string; readonly units: readonly LexicalSegment[]; readonly unresolvedTail?: true;
} {
  if (!tail.length) return { projectionText: command, units };
  const first = units[0];
  if (units.length > 1 || first?.expandedFunction || first?.tokens.some(({ role, syntax }) => role === "redirect" || syntax)) {
    return { projectionText: command, units, unresolvedTail: true };
  }
  let projectionText = command;
  const tokens = [...(first?.tokens ?? [])];
  for (const word of tail) {
    const start = projectionText.length + 1;
    projectionText = `${projectionText} ${quoteCommandToken(word.value)}`;
    tokens.push({ ...word, start, end: projectionText.length });
  }
  return { projectionText, units: [{ tokens, piped: false }] };
}

const JOINING_OPERATORS = new Set(["&&", "||", "|", "|&"]);

function hasIncompleteConnector(tokens: readonly ShellLexeme[]): boolean {
  return tokens.some((token, index) => {
    if (!token.syntax || !JOINING_OPERATORS.has(token.value)) return false;
    const before = tokens[index - 1];
    const after = tokens[index + 1];
    return !before || !after || Boolean(before.syntax && (SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(before.value) || before.value === "(")) ||
      Boolean(after.syntax && (SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(after.value) || after.value === ")"));
  });
}

function projectSegment(command: string, lexical: LexicalSegment, ranges: NonNullable<PreparedHeredocs["ranges"]>): ProjectedSegment | { readonly error: string } {
  const invocation = splitInvocation(lexical.tokens);
  if ("error" in invocation) return invocation;
  const first = lexical.tokens[0]?.start ?? 0;
  const last = lexical.tokens.at(-1)?.end ?? first;
  const document = invocation.redirects.some(({ operator }) => operator === "<<" || operator === "0<<" || operator.endsWith("<<-"));
  const range = document && ranges.find(({ start, end }) => first >= start && first < end);
  if (document && !range) return { error: "Heredoc header has no prepared body." };
  const words = invocation.words as readonly ShellLexeme[];
  const unwrapped = unwrapExecutable(words, leadingControlCount(words));
  const index = unwrapped.index ?? words.length;
  let effectiveWords = words.slice(index);
  const executable = effectiveWords[0];
  const runtimeExecutable = words.some(({ runtimeOperand }, position) => position <= index && runtimeOperand !== undefined);
  const lookup = executable?.dynamic && !runtimeExecutable ? COMMAND_LOOKUP_TOKEN.exec(executable.value)?.[1] : undefined;
  const homeExecutable = executable && isLiteralHomeExecutable(command, executable);
  if (lookup && executable) effectiveWords = [{ ...executable, value: lookup }, ...effectiveWords.slice(1)];
  const argv = wordValues(effectiveWords);
  const originalStart = range ? range.start : first;
  return {
    ...lexical, invocation, effectiveWords, argv, innerCommand: unwrapped.innerCommand,
    selectionError: unwrapped.selectionError, prefixPositions: unwrapped.prefixPositions,
    directExecutable: index === 0 && executable !== undefined && (!executable.dynamic || TEST_COMMANDS.has(executable.value)),
    programSource: selectProgram(effectiveWords), runnerInterpreter: selectRunnerInterpreter(effectiveWords),
    originalText: command.slice(originalStart, range ? range.end : last), originalStart,
    hasDocument: document,
    uncertainExecutable: runtimeExecutable || Boolean(executable?.dynamic && !lookup && !homeExecutable && !TEST_COMMANDS.has(executable.value)),
  };
}

const SIMPLE_PROGRAM_SCALAR = /\$(?:\{([A-Za-z_]\w*)\}|([A-Za-z_]\w*))/gu;

export function resolveInitialShellProgram(command: string, resolveScalar: (name: string, loopVariable: boolean) => string | undefined): string | undefined {
  if (!command.includes("$")) return undefined;
  const parsed = parseShell(command);
  if ("error" in parsed) return undefined;
  const [unit] = parsed.segments;
  if (!unit?.directExecutable || unit.expandedFunction || unit.originalStart !== command.search(/\S/u)) return undefined;
  const source = unit.programSource;
  if (source.kind !== "shell" || !source.word.dynamic || !unit.invocation.redirects.every(isStaticOutputRedirect)) return undefined;
  const { start, end } = source.word;
  const template = command.slice(start + 1, end - 1);
  if (command[start] !== '"' || command[end - 1] !== '"' || /["\\`]/u.test(template)) return undefined;

  const loopNames = literalShellLoopVariables(template);
  const text = template.replaceAll(SIMPLE_PROGRAM_SCALAR, (reference, braced: string | undefined, plain: string | undefined) => {
    const name = braced ?? plain ?? "";
    return resolveScalar(name, loopNames.has(name)) ?? reference;
  });
  if (text.includes("$")) return undefined;
  return command.slice(0, start + 1) + text + command.slice(end - 1);
}

function staticFileRedirect(redirect: Redirect) {
  if (redirect.target.dynamic || !redirect.target.value) return undefined;
  const effect = redirectEffect(redirect);
  return "error" in effect || effect.kind !== "file" ? undefined : effect;
}

function isStaticOutputRedirect(redirect: Redirect): boolean {
  const effect = staticFileRedirect(redirect);
  return Boolean(effect?.write && !effect.read && effect.fd !== 0);
}

function literalShellLoopVariables(text: string): ReadonlySet<string> {
  const parsed = parseShell(text);
  const names = new Set<string>();
  if ("error" in parsed) return names;
  for (const { tokens } of parsed.segments) {
    const [keyword, variable, inWord, ...values] = tokens;
    if (keyword?.syntax && keyword.value === "for" && variable && /^[a-z][a-z0-9_]*$/u.test(variable.value) &&
      inWord?.value === "in" && values.every((word) => word.role === "word" && !word.dynamic && !word.syntax)) {
      names.add(variable.value);
    }
  }
  return names;
}

export interface ShellLoopList {
  readonly name: string;
  readonly start: number;
  readonly values: readonly ShellWord[];
}

const NAME_SETTERS: ReadonlySet<string> = new Set(["read", "mapfile", "readarray", "getopts", "printf", "local", "declare", "typeset", "export", "readonly", "unset"]);
const UNREAD_SETTERS: ReadonlySet<string> = new Set(["eval", "source", ".", "trap", "let"]);
const ASSIGNED_NAME = /^([A-Za-z_]\w*)\+?=/u;

export function shellLoopLists(command: string): readonly ShellLoopList[] {
  if (!/\bfor\b/u.test(command)) return [];
  const parsed = parseShell(command);
  if ("error" in parsed || parsed.definitions.names.size > 0) return [];
  const loops: ShellLoopList[] = [];
  const setElsewhere = new Set<string>();
  for (const { tokens } of parsed.segments) {
    const [keyword, variable, inWord, ...values] = tokens;
    const opensLoop = keyword?.syntax === true && (keyword.value === "for" || keyword.value === "select");
    const hasList = opensLoop && keyword.value === "for" && variable !== undefined && /^[A-Za-z_]\w*$/u.test(variable.value) && inWord?.value === "in";
    if (opensLoop && !hasList) return [];
    if (hasList) {
      loops.push({ name: variable.value, start: keyword.start, values: values.filter(({ syntax }) => !syntax) });
      continue;
    }
    const texts = tokens.filter(({ syntax }) => !syntax).map(({ value }) => value);
    const program = texts.find((text) => !ASSIGNED_NAME.test(text)) ?? "";
    if (UNREAD_SETTERS.has(program) || tokens.some(({ arithmeticCarrier }) => arithmeticCarrier)) return [];
    for (const name of namesSetBy(texts, program)) setElsewhere.add(name);
  }
  return loops.filter(({ name }) => !setElsewhere.has(name));
}

function namesSetBy(texts: readonly string[], program: string): readonly string[] {
  const setsNames = NAME_SETTERS.has(program);
  return texts.flatMap((text) => {
    const assigned = ASSIGNED_NAME.exec(text)?.[1];
    if (assigned) return [assigned];
    return setsNames ? [text] : [];
  });
}

function leadingControlCount(words: readonly ShellLexeme[]): number {
  let index = 0;
  while (words[index]?.syntax && SHELL_LEADING_CONTROL_WORDS.has(words[index]?.value ?? "")) {
    if (LOOP_HEADER_CONTROL_WORDS.has(words[index]?.value ?? "")) return words.length;
    index += 1;
  }
  return index;
}

interface ShellAnalysis {
  readonly classification: CommandClassification;
  readonly segments: readonly ExecutableCommandSegment[];
  readonly splitHasExecutable?: boolean;
}

interface InspectionWalk {
  nextSegmentId: number;
  readonly idleWords?: ShellWord[];
}

const MAX_SHELL_INSPECTION_DEPTH = 5;
const INSPECTION_LIMIT_REASON = "GuardMe could not inspect all nested shell work within its inspection limit.";
const UNKNOWN_CHILD_REASON = "GuardMe could not safely resolve a child command's arguments or destinations.";
export const RUNTIME_CHILD_REVIEW = "GuardMe requires one-call approval for child arguments or destinations supplied at runtime.";

interface SplitInvocationInput {
  readonly carrierId: number;
  readonly words: readonly ShellWord[];
  readonly redirects: readonly Redirect[];
  readonly documents: readonly HeredocInput[];
  readonly piped: boolean;
}

function analyzeShellCommand(command: string, depth: number, sourceKind: CommandSegmentSourceKind, walk: InspectionWalk, onInspect?: SourceInspector, split?: SplitInvocationInput): ShellAnalysis {
  const parsed = parseShell(command, split?.words);
  if (depth > MAX_SHELL_INSPECTION_DEPTH) {
    const pending = "error" in parsed || parsed.unresolvedTail || parsed.segments.some(hasPendingInvocation) || parsed.subcommands.length > 0;
    return { classification: pending ? inspectionError(command, "limit", INSPECTION_LIMIT_REASON) : noExecutableClassification(command), segments: [] };
  }
  if ("error" in parsed) return { classification: inspectionError(command, "syntax", parsed.error), segments: [] };
  const classes: SegmentClassification[] = parsed.doubt === undefined ? []
    : [withPriority(inspectionError(command, parsed.documents.some(({ text }) => mayExposeSecret(text)) ? "syntax" : "source", parsed.doubt))];
  const segments: ExecutableCommandSegment[] = [];
  const checkedSubstitutions = new Map<number, number>();
  for (const subcommand of parsed.subcommands) {
    const nested = analyzeShellCommand(subcommand.command, depth + 1, sourceKindForSubcommand(subcommand), walk, onInspect);
    classes.push(withPriority(rebaseNestedClassification(command, subcommand, nested.classification)));
    segments.push(...nested.segments);
    checkedSubstitutions.set(subcommand.start, subcommand.end);
  }
  const expanded = parsed.documents.filter(({ expands, text }) => expands && /\$\(|`/u.test(text)).map(({ text }) => `: "${text.replaceAll('"', "")}"`);
  for (const text of [...textsHandedToShells(parsed), ...expanded.filter((command) => !("error" in parseShell(command)))]) {
    const nested = analyzeShellCommand(text, depth + 1, "substitution", walk, onInspect);
    classes.push(withPriority({ ...nested.classification, rawCommand: command, normalizedCommand: normalizeCommandText(command) }));
    segments.push(...nested.segments);
  }
  const units = inspectLexicalUnits(parsed, { depth, sourceKind, walk, onInspect, names: parsed.definitions.names,
    documents: parsed.documents, checkedSubstitutions }, split);
  classes.push(...units.classes);
  segments.push(...units.segments);
  if (split && parsed.unresolvedTail) {
    classes.push(withPriority({ ...inspectionError(command, "source", UNKNOWN_CHILD_REASON),
      unresolvedChildren: [{ segmentId: split.carrierId, kind: "arguments" }] }));
  }
  const splitHasExecutable = split !== undefined && !parsed.unresolvedTail && parsed.segments.some(
    ({ argv, uncertainExecutable, selectionError }) => argv[0] && !uncertainExecutable && !selectionError);
  return { classification: aggregateClassifications(command, classes), segments, splitHasExecutable };
}

function textsHandedToShells({ segments, documents }: ParsedShell): readonly string[] {
  return segments.flatMap((unit, index) => {
    const giver = segments[index - 1];
    if (!unit.piped || unit.programSource.kind !== "stdin" || !unit.programSource.shell || !giver) return [];
    const [name, ...words] = giver.effectiveWords;
    if (name?.value === "cat") return documents.filter(({ markerStart }) => giver.invocation.redirects.some(({ target }) => target.start === markerStart)).map(({ text }) => text);
    if (name?.value === "echo") return [words.map(({ value }) => value).join(" ")];
    return name?.value === "printf" ? words.map(({ value }) => value.replaceAll(String.raw`\n`, "\n")) : [];
  });
}

function inspectLexicalUnits(parsed: ParsedShell, inspection: InvocationInspection, split: SplitInvocationInput | undefined): {
  readonly classes: readonly SegmentClassification[]; readonly segments: readonly ExecutableCommandSegment[];
} {
  const classes: SegmentClassification[] = [];
  const segments: ExecutableCommandSegment[] = [];
  const forwarding = split?.words.length && !parsed.unresolvedTail ? { forwarded: true as const } : {};
  for (const [index, unit] of parsed.segments.entries()) {
    collectIdleUnitWords(unit, inspection.walk);
    if (!hasPendingInvocation(unit)) continue;
    const redirects = checkedProcessRedirects(unit.invocation, inspection.checkedSubstitutions);
    const checkedUnit = redirects === unit.invocation.redirects ? unit : { ...unit, invocation: { ...unit.invocation, redirects } };
    const inherited = parsed.segments.length === 1 && redirects.length === 0 ? split : undefined;
    const child = inherited ? withInheritedStdin(checkedUnit, inherited.redirects, inherited.piped) : checkedUnit;
    const local = analyzeInvocation(parsed.projectionText, child, { ...inspection, documents: inherited?.documents ?? parsed.documents,
      ...forwarding,
      ...(takesFileNames(parsed, index) ? { fileNamesPiped: true } : {}) });
    classes.push(withPriority(local.classification));
    segments.push(...local.segments);
  }
  return { classes, segments };
}

function collectIdleUnitWords(unit: ProjectedSegment, walk: InspectionWalk): void {
  if (unit.argv.length === 0) walk.idleWords?.push(...unit.invocation.words, ...unit.invocation.redirects.map(({ target }) => target));
  walk.idleWords?.push(...unit.expandedFunction ?? []);
}

function hasPendingInvocation(unit: ProjectedSegment): boolean {
  return unit.argv.length > 0 || unit.invocation.redirects.length > 0 || unit.innerCommand !== undefined || unit.selectionError !== undefined;
}

function checkedProcessRedirects(invocation: InvocationWords, checked: ReadonlyMap<number, number>): InvocationWords["redirects"] {
  const uninspected = ({ target }: InvocationWords["redirects"][number]) => target.processSubstitution && checked.get(target.start) !== target.end;
  if (!invocation.redirects.some(uninspected)) return invocation.redirects;
  return invocation.redirects.map((redirect) => uninspected(redirect)
    ? { ...redirect, target: { ...redirect.target, processSubstitution: undefined } }
    : redirect);
}

interface InvocationInspection {
  readonly documents: readonly HeredocInput[];
  readonly names: ReadonlySet<string>;
  readonly depth: number;
  readonly sourceKind: CommandSegmentSourceKind;
  readonly walk: InspectionWalk;
  readonly onInspect?: SourceInspector;
  readonly checkedSubstitutions: ReadonlyMap<number, number>;
  readonly runtimeArguments?: RuntimeArguments;
  readonly forwarded?: true;
  readonly fileNamesPiped?: true;
}

function analyzeInvocation(command: string, projected: ProjectedSegment, inspection: InvocationInspection): ShellAnalysis {
  const { walk, sourceKind } = inspection;
  const segmentId = walk.nextSegmentId++;
  const wrappers = selectWrapperChildren(command, projected);
  const unit = withoutForwardedRunner(projected, wrappers);
  const { runtimeArguments } = inspection;
  const appends = runtimeArguments === "append" || runtimeArguments === "append-one";
  const source = runtimeProgramUnbound(command, unit, wrappers, appends)
    ? { kind: "error" as const, reason: "GuardMe could not safely select a program with runtime child arguments." }
    : selectInspection(unit, inspection.documents);
  const trap = trapCommandBody(unit.argv, inspection.names);
  const nested = inspectNestedProgram(unit, source, inspection, segmentId, trap);
  const wrapped = inspectExistingWrapper(command, unit, wrappers, inspection);
  const startupReview = invocationStartupReview(command, unit, source, [nested, ...wrapped]);
  const child = sourceKind !== "top-level" && sourceKind !== "pipeline";
  const pendingArguments = wrappers.unresolved || runtimeArguments === "unresolved" || unit.selectionError !== undefined || unit.innerCommand?.dynamic === true;
  const invocation = classifyInvocation(command, unit, { source, startupReview, segmentId, child, pendingArguments, runtimeArguments,
    substitution: sourceKind === "substitution" || sourceKind === "backtick-substitution" || sourceKind === "process-substitution",
    splitsCommand: nested?.splitHasExecutable === true && unit.innerCommand?.dynamic === false,
    fileNamesPiped: inspection.fileNamesPiped === true,
    unresolvedWrapper: wrappers.unresolved ? wrappers.name : undefined,
    checkedSubstitutions: inspection.forwarded ? undefined : inspection.checkedSubstitutions });
  const carrierKind = unit.piped && sourceKind === "top-level" ? "pipeline" : sourceKind;
  const literalTrap = trap !== undefined && !inspection.forwarded && unit.directExecutable &&
    unit.argv[0] === "trap" && unit.effectiveWords.every(({ dynamic }) => !dynamic);
  const inspected = invocationProgramInspected(source, nested, literalTrap);
  const segments = unit.argv.length ? [executableSegmentFromClassification(invocation, unit, command, carrierKind, inspected, segmentId)] : [];
  if (nested) segments.push(...nested.segments);
  for (const child of wrapped) segments.push(...child.segments);
  const classifications = [invocation.classification, ...(nested ? [withPriority(nested.classification)] : []), ...wrapped.map(({ classification }) => withPriority(classification))];
  return { classification: aggregateClassifications(unit.originalText, classifications), segments };
}

function runtimeProgramUnbound(command: string, unit: ProjectedSegment, wrappers: WrapperSelection, appends: boolean): boolean {
  const [name, ...args] = unit.argv;
  const source = unit.programSource;
  const runnerSource = unit.runnerInterpreter?.source;
  const programSources = runnerSource ? [source, runnerSource] : [source];
  if (programSources.some(usesRuntimeProgramWord)) return true;
  const runtimeWords = unit.effectiveWords.filter((word: ProgramWord) => word.runtimeOperand !== undefined);
  if (runtimeWords.length && programSources.some(hasUnboundProgramSource)) return true;
  if (isPackageManager(wrappers.name)) {
    const script = packageScriptName(wrappers.name, args);
    if (script && runtimeWords.some((word) => word.value === script)) return true;
  }
  if (!appends) return false;
  if (!name || unit.innerCommand || programSources.some(hasUnboundProgramSource) ||
    wrappers.children.some((child) => "program" in child || child.runtimeArguments !== undefined)) return true;
  if (wrappers.children.length) return false;
  const words = unit.effectiveWords.slice(1);
  const probe = { value: "argument", start: 0, end: 0, role: "word" as const, dynamic: true };
  if (isPackageManager(wrappers.name) && !packageScriptName(wrappers.name, args)) return true;
  return wrapperChildren(command, wrappers.name, [...words, probe], [...args, probe.value]).children.length > 0;
}

function hasUnboundProgramSource(source: ProgramSource): boolean {
  return source.kind === "stdin" || source.kind === "other" || source.kind === "review";
}

function usesRuntimeProgramWord(source: ProgramSource): boolean {
  if (source.kind === "file" || source.kind === "shell") return (source.word as ProgramWord).runtimeOperand !== undefined;
  return source.kind === "inline" && source.words.some((word: ProgramWord) => word.runtimeOperand !== undefined);
}

function invocationStartupReview(command: string, unit: ProjectedSegment, source: SelectedInspection, children: readonly (ShellAnalysis | undefined)[]): string | undefined {
  if ((unit.hasDocument || unit.inheritedLiteralStdin) && source.kind === "stdin") return documentStartupReview(command, unit);
  if (unit.hasDocument && children.some(childUsesDocument)) return documentStartupReview(command, unit);
  return undefined;
}

function childUsesDocument(analysis: ShellAnalysis | undefined): boolean {
  return analysis?.segments.some(({ programSource, invocation }) => programSource.kind === "stdin" && invocation.stdin === "data") ?? false;
}

function withoutForwardedRunner(unit: ProjectedSegment, wrappers: WrapperSelection): ProjectedSegment {
  const runner = unit.runnerInterpreter?.words[0];
  const forwarded = runner && wrappers.children.some((child) => "words" in child && child.words[0] === runner);
  return forwarded ? { ...unit, runnerInterpreter: undefined } : unit;
}

function invocationProgramInspected(source: SelectedInspection, nested: ShellAnalysis | undefined, literalTrap: boolean): boolean {
  const shellInspected = Boolean(nested && !nested.classification.inspectionError);
  if (literalTrap) return shellInspected;
  return "parts" in source && !source.reviewReason && (!source.shell || shellInspected);
}

function inspectExistingWrapper(command: string, unit: ProjectedSegment, wrappers: WrapperSelection, inspection: InvocationInspection): readonly ShellAnalysis[] {
  const sourceKind = sourceKindForWrapper(wrappers.name);
  if (inspection.depth >= MAX_SHELL_INSPECTION_DEPTH && wrappers.unresolved && wrappers.children.length === 0) {
    return [{ classification: inspectionError(unit.originalText, "limit", INSPECTION_LIMIT_REASON), segments: [] }];
  }
  return wrappers.children.map((child) => {
    const depth = inspection.depth + 1;
    const nested = "words" in child
      ? inspectForwardedInvocation(command, child, unit, { ...inspection, depth, sourceKind })
      : analyzeShellCommand(child.program, depth, sourceKind, inspection.walk, inspection.onInspect);
    const classification = nested.classification;
    return { ...nested, classification: {
      ...classification,
      reason: `Command wrapper '${wrappers.name}' invokes a child: ${classification.reason}`,
      matchedPatterns: [wrappers.name, ...classification.matchedPatterns],
    } };
  });
}

function inspectForwardedInvocation(command: string, child: ForwardedChild, caller: ProjectedSegment, inspection: InvocationInspection): ShellAnalysis {
  const { words } = child;
  const inherited = inspection.runtimeArguments === "append" || inspection.runtimeArguments === "append-one" ? inspection.runtimeArguments : undefined;
  const runtimeArguments = child.runtimeArguments ?? inherited;
  if (inspection.depth > MAX_SHELL_INSPECTION_DEPTH) {
    return { classification: inspectionError(caller.originalText, "limit", INSPECTION_LIMIT_REASON), segments: [] };
  }
  const forwardsStdin = STDIN_FORWARDING_WRAPPERS.has(basename(caller.argv[0] ?? "").toLowerCase());
  const unit = projectSegment(command, { tokens: words, piped: false }, []);
  if ("error" in unit) return { classification: inspectionError(caller.originalText, "syntax", unit.error), segments: [] };
  const childUnit = forwardsStdin ? withInheritedStdin(unit, caller.stdinRedirects ?? caller.invocation.redirects, caller.piped) : unit;
  return analyzeInvocation(command, { ...childUnit, originalText: sourceSpelling(command, words) }, { ...inspection, forwarded: true, runtimeArguments });
}

function withInheritedStdin(unit: ProjectedSegment, stdinRedirects: readonly Redirect[], piped: boolean): ProjectedSegment {
  const binding = stdinBinding(stdinRedirects).kind;
  const stdin = binding === "document" || binding === "file" ? "data" : binding;
  const inheritedLiteralStdin = binding === "document" || binding === "here-string";
  return { ...unit, piped: unit.piped || piped, invocation: { ...unit.invocation, stdin }, stdinRedirects, inheritedLiteralStdin };
}

function inspectNestedProgram(unit: ProjectedSegment, source: SelectedInspection, inspection: InvocationInspection, carrierId: number, trap: string | undefined): ShellAnalysis | undefined {
  const { depth, onInspect, walk } = inspection;
  const shellPart = selectedShellPart(source);
  const dynamicPlaceholder = shellPart?.dynamic && SCALAR_PROGRAM_PLACEHOLDER.test(shellPart.text.trim());
  if (dynamicPlaceholder && depth < MAX_SHELL_INSPECTION_DEPTH) return undefined;
  const split = unit.innerCommand;
  const program = shellPart?.text ?? split?.program ?? trap;
  if (program === undefined || depth < MAX_SHELL_INSPECTION_DEPTH) reportInspectedSource(source, onInspect);
  if (program === undefined) return undefined;
  const inspect = shellPart?.dynamic || split?.dynamic ? undefined : onInspect;
  const nested = analyzeShellCommand(program, depth + 1, "shell-wrapper", walk, inspect, splitInvocationInput(unit, inspection, carrierId));
  if (depth >= MAX_SHELL_INSPECTION_DEPTH && nested.classification.inspectionError !== "limit") reportInspectedSource(source, onInspect);
  return nested;
}

function selectedShellPart(source: SelectedInspection): { readonly text: string; readonly dynamic: boolean } | undefined {
  return "parts" in source && source.shell ? source.parts[0] : undefined;
}

function splitInvocationInput(unit: ProjectedSegment, inspection: InvocationInspection, carrierId: number): SplitInvocationInput | undefined {
  const split = unit.innerCommand;
  return split && { carrierId, words: split.following, redirects: unit.stdinRedirects ?? unit.invocation.redirects,
    documents: inspection.documents, piped: unit.piped };
}

function reportInspectedSource(source: SelectedInspection, onInspect: SourceInspector | undefined): void {
  if (!("parts" in source) || !onInspect) return;
  for (const part of source.parts) if (!part.dynamic) onInspect(source.kind, part.text);
}

function aggregateClassifications(command: string, classes: readonly SegmentClassification[]): CommandClassification {
  const selected = classes.reduce<SegmentClassification | undefined>((current, next) => !current || next.priority > current.priority ? next : current, undefined);
  return selected ? aggregateCommandClassification(command, selected, classes) : noExecutableClassification(command);
}

function inspectionError(command: string, kind: InspectionError, reason: string): CommandClassification {
  const unread = noExecutableClassification(command);
  return kind === "source" ? unresolvedSource(unread, reason)
    : { ...unread, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, reason, inspectionError: kind };
}

function unresolvedSource(classified: CommandClassification, reason: string): CommandClassification {
  return { ...classified, kind: "dangerous", risk: "dangerous", dangerous: true, requiresUserDecision: true, reason, inspectionError: "source", review: { mode: "once", reason } };
}

const SHELL_FUNCTION_NAME = /^[A-Za-z_][A-Za-z0-9_-]*$/u;

const FUNCTION_POSITIONAL = /\$(?:\{([1-9])\}|([1-9]))/gu;
const FUNCTION_UNMAPPED_POSITIONAL = /\$(?:#|\{[#@*]|\{[1-9][^}])/u;
const FUNCTION_POSITIONAL_CHANGERS: ReadonlySet<string> = new Set(["set", "getopts"]);
const FUNCTION_BRANCH_WORDS: ReadonlySet<string> = new Set(["if", "case", "for", "while", "until", "select", "&&", "||"]);

interface ShellFunctionDefinitions {
  readonly tokens: readonly ShellLexeme[];
  readonly names: ReadonlySet<string>;
  readonly bodies: ReadonlyMap<string, FunctionBody>;
}

interface FunctionBody {
  readonly definedAt: number;
  readonly tokens: readonly ShellLexeme[];
}

interface FunctionBodyRange {
  readonly name: string;
  readonly definedAt: number;
  readonly start: number;
  readonly end: number;
}

const SPECIAL_BUILTINS: ReadonlySet<string> = new Set(["break", "continue", "eval", "exec", "exit", "export", "readonly", "return", "set", "shift", "source", "times", "trap", "unset"]);

const BLOCK_STARTS: ReadonlyMap<string, string> = new Map([[")", "("], ["}", "{"], ["fi", "if"], ["done", "do"], ["esac", "case"]]);

interface OpenBlocks {
  readonly starts: string[];
  lastEnd?: ShellLexeme;
}

function followBlocks(open: OpenBlocks, token: ShellLexeme | undefined, previous: ShellLexeme | undefined): void {
  if (!token?.syntax) return;
  const start = BLOCK_STARTS.get(token.value);
  if (!start) {
    if ([...BLOCK_STARTS.values()].includes(token.value)) open.starts.push(token.value);
    return;
  }
  const afterStatement = previous !== undefined && (previous === open.lastEnd ||
    (previous.syntax === true && SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(previous.value) && !JOINING_OPERATORS.has(previous.value)));
  if (token.value !== ")" && !afterStatement) return;
  if (open.starts.at(-1) !== start) return;
  open.starts.pop();
  if (token.value !== ")") open.lastEnd = token;
}

function mayRemoveFunctions(tokens: readonly ShellLexeme[]): boolean {
  return tokens.some(({ value }, index) => value.replace(/["'\\]/gu, "").includes("unset") ||
    ((value === "." || value === "source") && (index === 0 || tokens[index - 1]?.syntax === true)));
}

function stripFunctionDefinitionHeaders(tokens: readonly ShellLexeme[]): ShellFunctionDefinitions {
  const kept: ShellLexeme[] = [];
  const found = new Set<string>();
  const names = new Set<string>();
  const ranges: FunctionBodyRange[] = [];
  const unsure = new Set<string>();
  const lasting = !mayRemoveFunctions(tokens);
  const open: OpenBlocks = { starts: [] };
  let bodyStart = -1;
  let bodyEnd = 0;
  for (let index = 0; index < tokens.length;) {
    const token = tokens[index];
    const header = functionHeader(tokens, index);
    if (!header) {
      keepFunctionToken(kept, open, tokens, index, bodyStart, bodyEnd);
      index += 1;
      continue;
    }
    const definedAt = token?.start ?? 0;
    const startsOnItsOwn = startsStandaloneDefinition(tokens, index, bodyEnd, open, lasting);
    index += header.length;
    bodyStart = index;
    const end = compoundCommandEnd(tokens, index);
    const surely = startsOnItsOwn && isCompleteShellDefinition(tokens, end, header.name);
    if (surely) {
      names.add(header.name);
      bodyEnd = end;
    }
    if (!surely || found.has(header.name)) unsure.add(header.name);
    found.add(header.name);
    const range = functionBodyRange(tokens, index, end, kept.length, header.name, definedAt);
    if (range) ranges.push(range);
  }
  return collectExpandableFunctions(kept, names, ranges, unsure);
}

function keepFunctionToken(kept: ShellLexeme[], open: OpenBlocks, tokens: readonly ShellLexeme[], index: number, bodyStart: number, bodyEnd: number): void {
  const token = tokens[index];
  if (token) kept.push(index === bodyStart ? { ...token, startsFunction: true } : token);
  if (index >= bodyEnd) followBlocks(open, token, tokens[index - 1]);
}

function startsStandaloneDefinition(tokens: readonly ShellLexeme[], start: number, priorBodyEnd: number, open: OpenBlocks, lasting: boolean): boolean {
  return lasting && open.starts.length === 0 && start >= priorBodyEnd && (start === 0 || isSyntax(tokens[start - 1], ";"));
}

function isCompleteShellDefinition(tokens: readonly ShellLexeme[], end: number | undefined, name: string): end is number {
  return end !== undefined && (end === tokens.length || isSyntax(tokens[end], ";")) && !SPECIAL_BUILTINS.has(name);
}

function functionBodyRange(tokens: readonly ShellLexeme[], start: number, end: number | undefined, keptStart: number, name: string, definedAt: number): FunctionBodyRange | undefined {
  if (end === undefined || tokens.slice(start, end).some((_token, offset) => functionHeader(tokens, start + offset))) return undefined;
  return { name, definedAt, start: keptStart, end: keptStart + end - start };
}

function collectExpandableFunctions(
  kept: readonly ShellLexeme[],
  names: ReadonlySet<string>,
  ranges: readonly FunctionBodyRange[],
  unsure: ReadonlySet<string>,
): ShellFunctionDefinitions {
  const outside = kept.filter((_token, position) => !containsFunctionPosition(ranges, position));
  const expandable = new Map(ranges.filter((range) => !unsure.has(range.name)).map(({ name, definedAt, start, end }) => [name, { definedAt, tokens: kept.slice(start + 1, end - 1) }] as const));
  const calls = splitCommandSegments(outside);
  const bodies = new Map([...expandable].filter(([, body]) => isExpandableFunctionBody(body.tokens) && calls.some((segment) => calledFunction(segment, expandable) === body)));
  const removed = ranges.filter((range) => bodies.has(range.name));
  return { tokens: kept.filter((_token, position) => !containsFunctionPosition(removed, position)), names, bodies };
}

function calledFunction({ tokens }: LexicalSegment, functions: ReadonlyMap<string, FunctionBody>): FunctionBody | undefined {
  const called = functions.get(functionCallName(tokens) ?? "");
  return called && (tokens[0]?.start ?? 0) > called.definedAt ? called : undefined;
}

function containsFunctionPosition(ranges: readonly FunctionBodyRange[], position: number): boolean {
  return ranges.some((range) => position >= range.start && position < range.end);
}

function functionHeader(tokens: readonly ShellLexeme[], index: number): { readonly name: string; readonly length: number } | undefined {
  const token = unquotedValue(tokens[index]);
  const next = unquotedValue(tokens[index + 1]);
  if (token === "function" && SHELL_FUNCTION_NAME.test(next)) {
    return { name: next, length: isSyntax(tokens[index + 2], "(") && isSyntax(tokens[index + 3], ")") ? 4 : 2 };
  }
  if (SHELL_FUNCTION_NAME.test(token) && isSyntax(tokens[index + 1], "(") && isSyntax(tokens[index + 2], ")")) {
    return { name: token, length: 3 };
  }
  return undefined;
}

function unquotedValue(token: ShellLexeme | undefined): string {
  if (!token) return "";
  return token.end - token.start === token.value.length ? token.value : "";
}

function isSyntax(token: ShellLexeme | undefined, spelling: string): boolean {
  return token?.syntax === true && token.value === spelling;
}

function compoundCommandEnd(tokens: readonly ShellLexeme[], start: number): number | undefined {
  if (!isSyntax(tokens[start], "{") && !isSyntax(tokens[start], "(")) return undefined;
  const open: OpenBlocks = { starts: [] };
  for (let index = start; index < tokens.length; index += 1) {
    followBlocks(open, tokens[index], tokens[index - 1]);
    if (open.starts.length === 0) return index + 1;
  }
  return undefined;
}

function isExpandableFunctionBody(body: readonly ShellLexeme[]): boolean {
  const words = wordValues(body);
  if (words.some((token) => FUNCTION_POSITIONAL_CHANGERS.has(token) || FUNCTION_UNMAPPED_POSITIONAL.test(token))) return false;
  return !words.includes("shift") || (!words.some((token) => FUNCTION_BRANCH_WORDS.has(token)) && splitCommandSegments(body).every(({ tokens }) => !wordValues(tokens).includes("shift") || shiftCount(tokens) !== undefined));
}

function shiftCount(segment: readonly ShellLexeme[]): number | undefined {
  if (segment[0]?.value !== "shift" || segment.length > 2) return undefined;
  if (segment.length === 1) return 1;
  const count = segment[1]?.value ?? "";
  return /^\d+$/u.test(count) ? Number(count) : undefined;
}

function functionCallName(segment: readonly ShellLexeme[]): string | undefined {
  const invocation = splitInvocation(segment);
  if ("error" in invocation) return undefined;
  return invocation.words[leadingControlCount(invocation.words)]?.value;
}

function expandFunctionCall(segment: LexicalSegment, bodies: ReadonlyMap<string, FunctionBody>): readonly LexicalSegment[] | undefined {
  const body = calledFunction(segment, bodies)?.tokens;
  if (!body) return undefined;
  const invocation = splitInvocation(segment.tokens);
  if ("error" in invocation) return undefined;
  const args = invocation.words.slice(leadingControlCount(invocation.words) + 1);
  const redirects = segment.tokens.filter((token, index) => token.role === "redirect" || segment.tokens[index - 1]?.role === "redirect");
  let remaining = args;
  const expanded: LexicalSegment[] = [];
  for (const statement of splitCommandSegments(body)) {
    const shifted = shiftCount(statement.tokens);
    if (shifted === undefined) {
      expanded.push({ ...statement, chained: undefined, afterAnd: undefined, inOrder: segment.inOrder && statement.inOrder, expandedFunction: args, tokens: expandFunctionPositionals(statement.tokens, remaining) });
    } else {
      remaining = remaining.slice(shifted);
    }
  }
  if (redirects.length) expanded.push({ tokens: redirects, piped: false });
  return expanded;
}

function expandFunctionPositionals(tokens: readonly ShellLexeme[], args: readonly ShellWord[]): readonly ShellLexeme[] {
  return tokens.flatMap((token) => {
    if (!token.dynamic || token.role !== "word") return [token];
    if (token.value === "$@" || token.value === "$*") return args.map((arg) => ({ ...arg, start: token.start, end: token.end }));
    const value = token.value.replaceAll(FUNCTION_POSITIONAL, (_match, braced?: string, bare?: string) => args[Number(braced ?? bare) - 1]?.value ?? "");
    return [{ ...token, value }];
  });
}

function segmentsWithFunctionCallsExpanded(definitions: ShellFunctionDefinitions): readonly LexicalSegment[] {
  return splitCommandSegments(definitions.tokens).flatMap((segment) => expandFunctionCall(segment, definitions.bodies) ?? [segment]);
}

function trapCommandBody(tokens: readonly string[], definedFunctions: ReadonlySet<string>): string | undefined {
  let index = 0;
  while (index < tokens.length && (isEnvAssignment(tokens[index] ?? "") || SHELL_LEADING_CONTROL_WORDS.has(basename(tokens[index] ?? "").toLowerCase()))) {
    index += 1;
  }
  if (basename(tokens[index] ?? "").toLowerCase() !== "trap") {
    return undefined;
  }
  const argument = tokens[index + 1];
  if (argument === undefined || argument === "-" || argument === "") {
    return "";
  }
  if (argument === "-l" || argument === "-p") return "";
  if (argument.startsWith("-")) return undefined;
  if (SHELL_FUNCTION_NAME.test(argument)) {
    return definedFunctions.has(argument) ? "" : undefined;
  }
  return argument;
}

function executableSegmentFromClassification(
  { classification: classified, redirectOnlyDanger }: InvocationClassification,
  unit: ProjectedSegment,
  command: string,
  sourceKind: CommandSegmentSourceKind,
  programInspected: boolean,
  segmentId: number,
): ExecutableCommandSegment {
  const { priority: _priority, ...classificationWithoutPriority } = classified;
  const { originalText, invocation, effectiveWords, argv, programSource, directExecutable } = unit;
  const commandName = classified.commandName && classified.commandName !== "redirection" ? classified.commandName : basename(argv[0] ?? "").toLowerCase();
  const submittedGrants = segmentGrantCandidates(command, unit);
  const allowCandidates = classified.inspectionError ? [] : submittedGrants;
  const documentSpelling = unit.hasDocument && programInspected ? inspectedDocumentSpelling(unit) : undefined;
  const normalizedText = renderedInvocation(unit, sourceKind);
  const matchCandidates = uniqueStrings([originalText, ...submittedGrants, ...effectiveCandidates(command, unit),
    ...(documentSpelling ? [documentSpelling] : []), ...(sourceKind === "find-exec" ? [normalizedText] : [])]);
  const grantWildcard = !classified.inspectionError && !(classified.review && unit.hasDocument);
  const wildcardCandidate = grantWildcard ? documentSpelling ?? wildcardOnlyCandidate(command, unit, normalizedText) : undefined;
  return {
    segmentId, originalText, normalizedText, commandName, sourceKind, ...segmentFlowFlags(unit, sourceKind),
    action: classified.primaryAction, actions: classified.actions, risk: classified.risk,
    matchedPatterns: classified.matchedPatterns, targetPaths: classified.targetPaths,
    hardDenied: classified.hardDenied, dangerous: classified.dangerous, requiresUserDecision: classified.requiresUserDecision,
    reason: classified.reason, credentialAccess: classified.credentialAccess,
    classification: classificationWithoutPriority, matchCandidates, allowCandidates,
    wildcardOnlyCandidate: wildcardCandidate,
    ...(redirectOnlyDanger ? { redirectOnlyDanger } : {}),
    invocation, effectiveWords, prefixPositions: unit.prefixPositions, argv, directExecutable, programSource, programInspected, runnerInterpreter: unit.runnerInterpreter,
  };
}

function segmentFlowFlags(unit: ProjectedSegment, sourceKind: CommandSegmentSourceKind) {
  return {
    ...(unit.piped ? { piped: true as const } : {}),
    ...(unit.chained ? { chained: true as const } : {}),
    ...(unit.afterAnd ? { afterAnd: true as const } : {}),
    ...(unit.inOrder ? { inOrder: true as const } : {}),
    ...(unit.namesStay && (sourceKind === "top-level" || sourceKind === "pipeline") ? { namesStay: true as const } : {}),
  };
}

function sourceKindForSubcommand(subcommand: ShellSubcommand): CommandSegmentSourceKind {
  if (subcommand.syntax === "process substitution") {
    return "process-substitution";
  }
  if (subcommand.syntax === "backtick substitution") {
    return "backtick-substitution";
  }
  return "substitution";
}

function sourceKindForWrapper(commandName: string): CommandSegmentSourceKind {
  if (commandName === "find") {
    return "find-exec";
  }
  if (commandName === "npx" || commandName === "bunx" || commandName === "npm" || commandName === "pnpm" || commandName === "yarn" || commandName === "bun") {
    return "package-runner";
  }
  return "wrapper";
}

export function tokenizeShellCommand(command: string): readonly string[] {
  const heredocs = prepareShellHeredocs(command);
  if (heredocs.error) return ["${GUARDME_UNINSPECTABLE_HEREDOC}"];
  const legacy = lexShellCommand(heredocs.command, {});
  return "error" in legacy ? [] : wordValues(legacy.tokens);
}

export interface RuntimeFileInvocation {
  readonly source: { readonly kind: "find"; readonly root: string; readonly tests: readonly string[] } | { readonly kind: "git" };
  readonly piped: boolean;
  readonly perFile: boolean;
  readonly child: readonly string[];
  readonly action: "read" | "list" | "delete";
}

export function selectRuntimeFileInvocation(command: string): RuntimeFileInvocation | undefined {
  if (!/^[	 -~]+$/u.test(command)) return undefined;
  const lexed = lexShellCommand(command, {});
  if ("error" in lexed) return undefined;
  const pipe = lexed.tokens.findIndex(({ syntax, value }) => syntax && value === "|");
  if (!lexed.tokens.every((word, index) => index === pipe || isLiteralRuntimeFileWord(command, word))) return undefined;
  const argv = wordValues(lexed.tokens);
  if (pipe !== -1) {
    if (argv[pipe + 1] !== "xargs") return undefined;
    const xargs = runtimeXargsOptions(argv.slice(pipe + 2));
    if (!xargs) return undefined;
    const producer = argv.slice(0, pipe);
    const print0 = producer.at(-1) === "-print0";
    if (print0 !== xargs.nul) return undefined;
    return literalRuntimeFileInvocation(print0 ? producer.slice(0, -1) : producer, xargs.child, true, xargs.perFile);
  }
  const exec = argv.indexOf("-exec");
  const terminator = argv.at(-1);
  if (exec === -1 || argv.at(-2) !== "{}" || (terminator !== "+" && terminator !== ";")) return undefined;
  return literalRuntimeFileInvocation(argv.slice(0, exec), argv.slice(exec + 1, -2), false, terminator === ";");
}

function runtimeXargsOptions(args: readonly string[]): { readonly nul: boolean; readonly perFile: boolean; readonly child: readonly string[] } | undefined {
  let nul = false;
  let perFile = false;
  let index = 0;
  for (; index < args.length && args[index]!.startsWith("-"); index += 1) {
    const option = args[index]!;
    if (option === "-r" || option === "--no-run-if-empty") continue;
    const flags = /^-(0?)(?:n(\d*))?$/u.exec(option);
    if (!flags || option === "-") return undefined;
    nul ||= flags[1] === "0";
    if (flags[2] === undefined) continue;
    const count = flags[2] === "" ? args[++index] : flags[2];
    if (!count || !/^\d+$/u.test(count) || Number(count) === 0) return undefined;
    perFile = Number(count) === 1;
  }
  return { nul, perFile, child: args.slice(index) };
}

function isLiteralRuntimeFileWord(command: string, word: ShellLexeme): boolean {
  if (word.role !== "word" || word.syntax || word.processSubstitution) return false;
  return !word.dynamic || (word.value === "{}" && isLiteralRuntimeTemplate(command, word));
}

const RUNTIME_READ_CHILDREN: ReadonlyMap<string, RegExp> = new Map([
  ["cat", /^-[nbsAE]+$/u],
  ["head", /^-(?:n?\d+|[nc])$|^\d+$/u],
  ["tail", /^-(?:n?\d+|[nc])$|^\d+$/u],
  ["ls", /^-[laAhdtrS1]+$/u],
  ["file", /^-[bL]+$/u],
  ["sha256sum", /^-b$/u],
  ["md5sum", /^-b$/u],
]);
const GREP_FLAGS = /^-[lLnHhcivwxFEoqs]+$/u;
const GREP_PATTERN = /^[\w.][\w.-]*$/u;

function literalRuntimeFileInvocation(producer: readonly string[], child: readonly string[], piped: boolean, perFile: boolean): RuntimeFileInvocation | undefined {
  const source = runtimeFileSource(producer, piped);
  if (!source) return undefined;
  const [name, ...args] = child;
  if (!name) return undefined;
  const options = RUNTIME_READ_CHILDREN.get(name);
  if (options && args.every((arg) => options.test(arg))) return { source, piped, perFile, child, action: name === "ls" ? "list" : "read" };
  const pattern = args.findIndex((arg) => !GREP_FLAGS.test(arg));
  if (name === "grep" && pattern === args.length - 1 && GREP_PATTERN.test(args[pattern]!)) return { source, piped, perFile, child, action: "read" };
  if (!piped && name === "rm" && args.every((arg) => arg === "-f")) return { source, piped, perFile, child, action: "delete" };
  return undefined;
}

const FIND_FLAG_TESTS: ReadonlySet<string> = new Set(["!", "-not", "-a", "-and", "-o", "-or", "-empty"]);
const FIND_VALUE_TESTS: ReadonlyMap<string, RegExp> = new Map([
  ["-name", /^[\w.*?-]+$/u],
  ["-iname", /^[\w.*?-]+$/u],
  ["-path", /^[\w.*?/-]+$/u],
  ["-ipath", /^[\w.*?/-]+$/u],
  ["-type", /^[fdl]$/u],
  ["-maxdepth", /^\d+$/u],
  ["-mindepth", /^\d+$/u],
  ["-mtime", /^[+-]?\d+$/u],
  ["-mmin", /^[+-]?\d+$/u],
  ["-size", /^[+-]?\d+[ckMG]?$/u],
  ["-newer", /^[\w.][\w./-]*$/u],
]);

function runtimeFileSource(argv: readonly string[], piped: boolean): RuntimeFileInvocation["source"] | undefined {
  const [name, root, ...tests] = argv;
  if (piped && name === "git" && root === "ls-files" && argv.length === 2) return { kind: "git" };
  if (name !== "find" || !root || !/^\/?[\w.][\w./-]*$/u.test(root) || root.split("/").includes("..")) return undefined;
  for (let index = 0; index < tests.length; index += 1) {
    const test = tests[index]!;
    if (FIND_FLAG_TESTS.has(test)) continue;
    const value = FIND_VALUE_TESTS.get(test);
    const operand = tests[index + 1];
    if (!value || !operand || !value.test(operand) || operand.split("/").includes("..")) return undefined;
    index += 1;
  }
  return { kind: "find", root, tests };
}

const COMMAND_LOOKUP_TOKEN = /^\$\(\s*command\s+-v\s+([\w.+-]+)\s*\)$/u;

function lexShellCommand(command: string, documents: { readonly bodies?: NonNullable<PreparedHeredocs["bodies"]>; readonly inputs?: readonly HeredocInput[] }): Pick<ShellTokenizerState, "tokens" | "subcommands"> | { readonly error: string } {
  const state = shellTokenizer(0, 0);
  const bodyEnds = new Map(documents.bodies?.map(({ start, end }) => [start, end]));
  const headers = new Map(documents.inputs?.map((doc) => [doc.start, doc]));
  while (state.index < command.length && !state.error) {
    const afterBody = bodyEnds.get(state.index);
    if (afterBody !== undefined) {
      state.index = afterBody;
      continue;
    }
    const document = headers.get(state.index);
    if (document && state.groups > 0) return { error: "GuardMe does not follow '<<' in the brackets of a regex or a pattern. Put it in quotes." };
    if (document && state.negated > 0) return { error: NEGATED_GROUP_REASON };
    if (document) {
      pushShellTokenizerCurrent(state);
      readDocumentTokens(command, state, document);
      continue;
    }
    advanceShellTokenizer(command, state);
  }
  if (state.groups > 0 && !state.error) return { error: "A bracket of a regex or a pattern has no partner." };
  if (state.error || state.quote || state.braces.length > 0) return { error: state.error ?? "Unterminated shell quote." };
  pushShellTokenizerCurrent(state);
  return state;
}

const MAX_SHELL_NESTING = 2 * MAX_SHELL_INSPECTION_DEPTH;

function shellTokenizer(index: number, nesting: number): ShellTokenizerState {
  const state = { tokens: [], subcommands: [], current: "", dynamic: false, braces: [], groups: 0, negated: 0, nesting, ansiCQuote: false, index };
  return nesting > MAX_SHELL_NESTING ? { ...state, error: INSPECTION_LIMIT_REASON } : state;
}

function readDocumentTokens(command: string, state: ShellTokenizerState, input: HeredocInput): void {
  const operator = readRedirectOperator(command, input.start);
  if (!operator || "error" in operator) {
    state.error = "Invalid heredoc operator.";
    return;
  }
  state.tokens.push(
    { value: operator.token, role: "redirect", start: input.start, end: operator.nextIndex, dynamic: false },
    { value: input.marker, role: "word", start: input.markerStart, end: input.end, dynamic: false },
  );
  state.index = input.end;
}

function advanceShellTokenizer(command: string, state: ShellTokenizerState): void {
  const character = command[state.index] ?? "";
  const separates = !state.quote && state.braces.length === 0 && state.groups === 0;
  if (state.groups > 0 && state.braces.length > 0 && (character === "(" || character === ")")) {
    state.error = UNCLEAR_GROUP_REASON;
    return;
  }
  const unread = unreadStart(command, state, character);
  if (unread) {
    state.error = unread;
    return;
  }
  if (consumeAnsiCShellEscape(command, state, character) || consumeShellEscapeStart(command, state, character) || consumeShellQuoteBoundary(state, character)) return;
  if (separates && consumeShellBoundary(command, state, character)) return;
  if (consumeAnsiCQuotePrefix(command, state, character) || consumeSubstitution(command, state, character)) return;
  if (!state.quote && state.braces.length === 0 && consumeWordGroup(command, state, character)) return;
  if (separates && (consumeArithmeticCommand(command, state, character) || consumeShellOperatorToken(command, state, character))) return;

  appendShellCharacter(command, state, character, separates);
}

function appendShellCharacter(command: string, state: ShellTokenizerState, character: string, separates: boolean): void {
  state.start ??= state.index;
  if (state.braces.length === 0 && shellCharacterMayExpand(state, character)) {
    state.dynamic = true;
    state.otherExpansion = true;
    if (!isQuotedScalarExpansion(command, state)) state.uncertainWordBoundary = true;
  }
  if (character === "$" && command[state.index + 1] === "$" && state.quote !== "'") {
    consumeProcessId(command, state, separates);
    return;
  }
  if (state.quote !== "'" && character === "$" && command[state.index + 1] === "{") {
    if (state.braces.length === 0) state.braceStart = state.index;
    state.braces.push(state.quote);
    state.quote = undefined;
  } else if (!state.quote && character === "}") {
    if (state.braces.length === 1) compareBraceEnd(command, state);
    state.quote = state.braces.pop();
  }
  state.current += character;
  state.index += 1;
}

function consumeAnsiCShellEscape(command: string, state: ShellTokenizerState, character: string): boolean {
  if (!state.ansiCQuote || character !== "\\") return false;
  const parsed = readAnsiCEscape(command, state.index);
  state.current += parsed.value;
  state.index = parsed.endIndex + 1;
  return true;
}

function consumeShellEscapeStart(command: string, state: ShellTokenizerState, character: string): boolean {
  if (character !== "\\" || state.quote === "'") return false;
  const next = command[state.index + 1];
  if (next === "\n") {
    state.index += 2;
    return true;
  }
  if (next === undefined) {
    state.error = "Incomplete shell escape.";
    return true;
  }
  state.start ??= state.index;
  state.quotedWord = true;
  state.current += (state.quote ?? state.braces.at(-1)) === '"' && !'\\$\x60"'.includes(next) ? `\\${next}` : next;
  state.index += 2;
  return true;
}

function consumeShellQuoteBoundary(state: ShellTokenizerState, character: string): boolean {
  if (!isShellQuote(character)) return false;
  if (state.quote && state.quote !== character) return false;
  state.start ??= state.index;
  state.quotedWord = true;
  if (state.braces.length === 0 && state.quoteEnd !== undefined) {
    if (state.quoteEnd !== state.index + 1) state.error = UNCLEAR_BRACE_REASON;
    state.quoteEnd = undefined;
  }
  state.quote = state.quote ? undefined : character;
  state.ansiCQuote = false;
  state.index += 1;
  return true;
}

function consumeShellBoundary(command: string, state: ShellTokenizerState, character: string): boolean {
  if (character === "#" && state.start === undefined && !/[^\S \t\n]/u.test(command[state.index - 1] ?? "")) {
    consumeShellComment(command, state);
    return true;
  }
  if (!isShellWhitespace(character)) return false;
  pushShellTokenizerCurrent(state);
  const start = state.index;
  state.index += character === "\r" && command[start + 1] === "\n" ? 2 : 1;
  const previous = state.tokens.at(-1);
  if (isShellLineSeparator(character) && !(previous?.syntax && SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(previous.value))) {
    state.tokens.push({ value: ";", role: "word", start, end: state.index, dynamic: false, syntax: true });
  }
  return true;
}

function consumeShellComment(command: string, state: ShellTokenizerState): void {
  if (state.negated > 0) state.error = NEGATED_GROUP_REASON;
  while (state.index < command.length && command[state.index] !== "\n") state.index += 1;
  // bash 3.2 joins the next line to such a comment when it looks for the end of a substitution, so a `)` on that line ends nothing.
  if (state.nesting > 0 && command[state.index - 1] === "\\" && /^\n[^\n]*[()'"`\\]/u.test(command.slice(state.index))) {
    state.error = "GuardMe cannot tell where a '$(…)' ends when a comment in it ends with a backslash: bash 3.2 reads the next line as a part of that comment. Leave the backslash out.";
  }
}

function consumeAnsiCQuotePrefix(command: string, state: ShellTokenizerState, character: string): boolean {
  const quote = command[state.index + 1];
  if (state.quote || character !== "$" || !isShellQuote(quote)) return false;
  state.start ??= state.index;
  state.quotedWord = true;
  state.quote = quote;
  state.ansiCQuote = quote === "'";
  if (quote === '"') {
    state.dynamic = true;
    state.otherExpansion = true;
    state.uncertainWordBoundary = true;
  }
  state.index += 2;
  return true;
}

function shellCharacterMayExpand(state: ShellTokenizerState, character: string): boolean {
  if (state.quote === "'") return false;
  if (character === "$" || character === "`") return true;
  return !state.quote && ("*?[{}".includes(character) || (character === "~" && state.current === ""));
}

const SCALAR_PROGRAM_PLACEHOLDER = /^\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\}|\d|[?#*!$-])$/u;
const BRACED_SCALAR_PARAMETER = /^\$\{(?:[A-Za-z_]\w*|\d+|[?#*!$-])\}/u;

function isQuotedScalarExpansion(command: string, state: ShellTokenizerState): boolean {
  if (state.quote !== '"') return false;
  const next = command[state.index + 1];
  if (next === "@") return false;
  return next !== "{" || BRACED_SCALAR_PARAMETER.test(command.slice(state.index));
}

function consumeSubstitution(command: string, state: ShellTokenizerState, character: string): boolean {
  const start = state.index;
  const next = command[start + 1];
  if (state.quote === "'") return consumeSubstitutionInBracedQuotes(command, state, character, next);
  const isProcess = !state.quote && (character === "<" || character === ">") && next === "(";
  const isArithmetic = character === "$" && (next === "[" || command.startsWith("((", start + 1));
  let read: SubstitutionRead | undefined;
  if (isArithmetic) read = readArithmetic(command, start + 1, state.nesting + 1);
  else if (isProcess || (character === "$" && next === "(")) read = readSubstitution(command, start, state.nesting + 1, state.quote === '"' || state.braces.length > 0);
  else if (character === "`") read = readBackticks(command, start, state.quote ?? state.braces.at(-1));
  else return false;
  if (!read || "error" in read) {
    state.error = read?.error ?? "GuardMe reads '$((' as arithmetic. Put a space between the two brackets to run a group.";
    return true;
  }
  // bash 3.2 knows no comment in a substitution there, so the `)` in `$(ls # )` ends it.
  if (state.groups > 0 && !isBalanced(command.slice(start, read.end))) {
    state.error = UNCLEAR_GROUP_REASON;
    return true;
  }
  if (state.start === undefined && isProcess) state.processSubstitutionEnd = read.end;
  appendSubstitution(command, state, read, isArithmetic);
  return true;
}

function consumeSubstitutionInBracedQuotes(command: string, state: ShellTokenizerState, character: string, next: string | undefined): boolean {
  const substitution = character === "`" || (character === "$" && (next === "(" || next === "["));
  if (!substitution || state.braces.at(-1) !== '"') return false;
  const isCommand = character === "$" && next === "(" && command[state.index + 2] !== "(";
  const read = isCommand ? readSubstitution(command, state.index, state.nesting + 1, true) : undefined;
  // bash 3.2 takes the single quotes there as quotes, later versions as text, so the two read the same only without a quote or `}` in between.
  if (read && !("error" in read) && !/['}]/u.test(command.slice(state.index, read.end))) {
    appendSubstitution(command, state, read, false);
    return true;
  }
  state.error = "GuardMe does not follow a substitution between single quotes inside \"${…}\". Leave the single quotes out.";
  return true;
}

function appendSubstitution(command: string, state: ShellTokenizerState, read: SubstitutionText, isArithmetic: boolean): void {
  const start = state.index;
  state.start ??= start;
  state.dynamic = true;
  state.subcommands.push(...read.subcommands);
  if (isArithmetic) {
    state.otherExpansion = true;
  } else {
    state.substitutionSpans ??= [];
    state.substitutionSpans.push({ start, end: read.end });
  }
  if (state.quote !== '"') state.uncertainWordBoundary = true;
  state.current += command.slice(start, read.end);
  state.index = read.end;
}

const UNCLEAR_GROUP_REASON = "GuardMe cannot tell where the brackets of a regex or a pattern end when a '${…}' in them holds a bracket, or a command in them a bracket or quote without a partner. Put that part in a variable first.";
const NEGATED_GROUP_REASON = "GuardMe cannot tell how the shell reads '!(…)' with a '#' or a here-document in it: as a group, or as a pattern after 'shopt -s extglob'. Put a space behind the '!'.";

function consumeWordGroup(command: string, state: ShellTokenizerState, character: string): boolean {
  const isRegex = state.conditional === true && state.tokens.at(-1)?.value === "=~";
  if (!isWordGroupCharacter(command, state, character, isRegex)) return false;
  if (state.groups === 0 && character === "(" && !isRegex) state.patternStart = state.current.length - 1;
  if (character !== "|") state.groups += character === "(" ? 1 : -1;
  state.start ??= state.index;
  state.dynamic = true;
  state.otherExpansion = true;
  state.uncertainWordBoundary = true;
  state.current += character;
  state.index += 1;
  if (state.groups === 0 && state.patternStart !== undefined) {
    state.current = `${state.current.slice(0, state.patternStart)}*`;
    state.patternStart = undefined;
    state.groupPattern = true;
  }
  return true;
}

function isWordGroupCharacter(command: string, state: ShellTokenizerState, character: string, isRegex: boolean): boolean {
  if (state.groups > 0) return character === "(" || character === ")";
  if (character === "(") return isRegex || startsGroupPattern(command, state);
  return isRegex && character === "|";
}

function startsGroupPattern(command: string, state: ShellTokenizerState): boolean {
  const definesFunction = command[state.index + 1] === ")" && /^(?:$|[\s;&|()<>])/u.test(command.slice(state.index + 2, state.index + 3));
  return state.start !== undefined && /[?*+@!]$/u.test(state.current) && !definesFunction && !isNegatedGroup(state);
}

function isNegatedGroup(state: ShellTokenizerState): boolean {
  const previous = state.tokens.at(-1);
  return state.current === "!" && (!previous || previous.syntax === true || previous.value === "[[");
}

function consumeArithmeticCommand(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.start !== undefined || character !== "(" || command[state.index + 1] !== "(") return false;
  const previous = state.tokens.at(-1);
  const read = readArithmetic(command, state.index, state.nesting + 1);
  if (!read) return false;
  if ("error" in read) {
    state.error = read.error;
    return true;
  }
  if (previous?.value === "for") state.tokens.pop();
  const start = previous?.value === "for" ? previous.start : state.index;
  state.subcommands.push(...read.subcommands);
  state.tokens.push(
    { value: ":", role: "word", start, end: state.index, dynamic: false, arithmeticCarrier: true },
    { value: command.slice(state.index, read.end), role: "word", start: state.index, end: read.end, dynamic: true },
  );
  state.index = read.end;
  return true;
}

const UNTERMINATED_SUBSTITUTION = "Unterminated shell substitution.";

interface SubstitutionText {
  readonly subcommands: readonly ShellSubcommand[];
  readonly end: number;
}

type SubstitutionRead = SubstitutionText | { readonly error: string };

function substitutionText(text: string, syntax: ShellSubcommand["syntax"], start: number, end: number): SubstitutionText {
  return { subcommands: text.trim() === "" ? [] : [{ command: text, syntax, start, end }], end };
}

function readSubstitution(command: string, start: number, nesting: number, isQuoted = false): SubstitutionRead {
  const state = shellTokenizer(start + 2, nesting);
  const progress: SubstitutionProgress = { depth: 1, seen: 0, cases: [] };
  while (state.index < command.length && !state.error) {
    if (isBareBracketInBraces(state, command[state.index])) {
      return { error: "GuardMe cannot tell where a '$(…)' ends when a '${…}' in it holds a bracket outside quotes: bash 3.2 counts that bracket, later versions do not. Put the '${…}' between double quotes." };
    }
    advanceShellTokenizer(command, state);
    const closing = scanSubstitutionTokens(state.tokens, progress);
    if (!closing) continue;
    // bash 3.2 ends a quoted substitution at the `)` of the first case pattern, so it runs a `$(…)` that later versions see between single quotes.
    if (isQuoted && progress.hasCase && hasQuotedSubstitution(command.slice(start, closing.end))) return { error: UNCLEAR_CASE_REASON };
    return substitutionText(command.slice(start + 2, closing.start), command[start] === "$" ? "command substitution" : "process substitution", start, closing.end);
  }
  return { error: state.error ?? UNTERMINATED_SUBSTITUTION };
}

function hasQuotedSubstitution(text: string): boolean {
  return text.split("'").slice(1, -1).some((part) => part.includes("$(") || part.includes("`"));
}

function isBareBracketInBraces(state: ShellTokenizerState, character: string | undefined): boolean {
  return (character === "(" || character === ")") && state.braces.length > 0 && !state.quote && !state.braces.includes('"');
}

const UNCLEAR_CASE_REASON = "GuardMe cannot tell where a quoted '$(…)' with a 'case' in it ends when a command stands between single quotes in it. Run the 'case' outside of it.";

interface SubstitutionProgress {
  depth: number;
  seen: number;
  hasCase?: boolean;
  readonly cases: ("pattern" | "body")[];
}

function scanSubstitutionTokens(tokens: readonly ShellLexeme[], progress: SubstitutionProgress): ShellLexeme | undefined {
  for (; progress.seen < tokens.length; progress.seen += 1) {
    const token = tokens[progress.seen];
    if (startsCase(tokens, progress.seen)) {
      progress.cases.push("pattern");
      progress.hasCase = true;
    } else if (progress.cases.length > 0 && movesThroughCase(tokens, progress)) continue;
    if (isSyntax(token, "(")) progress.depth += 1;
    if (isSyntax(token, ")")) progress.depth -= 1;
    if (progress.depth === 0) return token;
  }
  return undefined;
}

function startsCase(tokens: readonly ShellLexeme[], index: number): boolean {
  if (tokens[index]?.value !== "in") return false;
  const start = index - (isSyntax(tokens[index - 1], ";") ? 3 : 2);
  return isSyntax(tokens[start], "case") && startsCommand(tokens, start);
}

function startsCommand(tokens: readonly ShellLexeme[], index: number): boolean {
  let at = index - 1;
  while (at >= 0 && !isShellOperator(tokens[at]) && (tokens[at]?.syntax || tokens[at]?.value === "time")) at -= 1;
  return at < 0 || isShellOperator(tokens[at]);
}

function isShellOperator(token: ShellLexeme | undefined): boolean {
  return token?.syntax === true && /^[;&|()]+$/u.test(token.value);
}

function withoutCasePatterns(tokens: readonly ShellLexeme[]): readonly ShellLexeme[] {
  if (!tokens.some((token) => isSyntax(token, "case"))) return tokens;
  const kept: ShellLexeme[] = [];
  let open = 0;
  let index = 0;
  while (index < tokens.length) {
    const token = tokens[index]!;
    kept.push(token);
    const opens = startsCase(tokens, index);
    if (opens && isSyntax(tokens[index - 1], ";")) kept.splice(-2, 1);
    if (opens) open += 1;
    else if (isSyntax(token, "esac") && startsCommand(tokens, index)) open = Math.max(0, open - 1);
    const skipPattern = opens || (open > 0 && token.syntax && CASE_BRANCH_ENDS.has(token.value));
    const end = skipPattern ? casePatternEnd(tokens, index + 1) : undefined;
    index = (end ?? index) + 1;
  }
  return kept;
}

function casePatternEnd(tokens: readonly ShellLexeme[], start: number): number | undefined {
  let index = start;
  while (isSyntax(tokens[index], ";")) index += 1;
  if (isSyntax(tokens[index], "(")) index += 1;
  while (tokens[index]?.role === "word" && !isShellOperator(tokens[index])) {
    if (isSyntax(tokens[index + 1], ")")) return index;
    if (!isSyntax(tokens[index + 1], "|")) return undefined;
    index += 2;
  }
  return undefined;
}

function movesThroughCase(tokens: readonly ShellLexeme[], { seen, cases }: SubstitutionProgress): boolean {
  const token = tokens[seen];
  const isInPattern = cases.at(-1) === "pattern";
  if (isSyntax(token, "esac") && (isInPattern || startsCommand(tokens, seen))) {
    cases.pop();
    return true;
  }
  if (isInPattern && isSyntax(token, ")")) cases[cases.length - 1] = "body";
  else if (!isInPattern && token?.syntax && CASE_BRANCH_ENDS.has(token.value)) cases[cases.length - 1] = "pattern";
  return isInPattern;
}

function readBackticks(command: string, start: number, around: ShellQuote | undefined): SubstitutionRead {
  let end = start + 1;
  while (end < command.length && command[end] !== "`") end += command[end] === "\\" ? 2 : 1;
  if (end >= command.length) return { error: UNTERMINATED_SUBSTITUTION };
  const text = command.slice(start + 1, end).replace(around === '"' ? /\\([$`\\"])/gu : /\\([$`\\])/gu, "$1");
  return substitutionText(text, "backtick substitution", start, end + 1);
}

const PROCESS_SUBSTITUTION = /[<>](?:\\\n)*\(/uy;

function readArithmetic(command: string, start: number, nesting: number): SubstitutionRead | undefined {
  const [open, close, width] = command[start] === "[" ? ["[", "]", 1] as const : ["(", ")", 2] as const;
  const state = shellTokenizer(start + width, nesting);
  let depth = 1;
  while (state.index < command.length && !state.error) {
    const character = command[state.index];
    if (character === "'") return { error: "GuardMe does not follow single quotes in arithmetic. Leave them out, or write '( (' for a group." };
    if (character === open) depth += 1;
    if (character === close) depth -= 1;
    if (depth > MAX_SHELL_NESTING) return { error: INSPECTION_LIMIT_REASON };
    if (depth === 0) return finishArithmetic(command, state, width, close);
    if (command.startsWith("$[", state.index)) {
      state.index += 1;
      continue;
    }
    advanceArithmetic(command, state, character === '"');
  }
  return { error: state.error ?? UNTERMINATED_SUBSTITUTION };
}

function finishArithmetic(command: string, state: ShellTokenizerState, width: number, close: string): SubstitutionRead | undefined {
  const end = state.index + width;
  if (width === 2 && command[end - 1] !== close) return undefined;
  const isClear = state.subcommands.every((sub) => isBalanced(command.slice(sub.start, sub.end)));
  return isClear ? { subcommands: state.subcommands, end } : { error: "GuardMe cannot tell where arithmetic ends when a command in it has a bracket or quote without a partner. Run that command outside of it." };
}

function advanceArithmetic(command: string, state: ShellTokenizerState, doubleQuotedGroup: boolean): void {
  state.quote = doubleQuotedGroup ? undefined : '"';
  state.braces.length = 0;
  do {
    PROCESS_SUBSTITUTION.lastIndex = state.index;
    if (PROCESS_SUBSTITUTION.test(command)) {
      state.error = "GuardMe does not follow '<(' in arithmetic. Put a space before the '(', or write '( (' for a group.";
      return;
    }
    advanceShellTokenizer(command, state);
  } while (doubleQuotedGroup && state.index < command.length && !state.error && (state.quote || state.braces.length > 0));
}

const SPLIT_SIGN = /\$(?:\\\n)+[{(['"$]|[<>](?:\\\n)+\(/uy;
const COMMAND_BRACE = /\$\{(?:\\\n)*[ \t\n|]/uy;

function unreadStart(command: string, state: ShellTokenizerState, character: string): string | undefined {
  const isText = state.quote === "'" && state.braces.at(-1) !== '"';
  if (isText || (character !== "$" && (state.quote || (character !== "<" && character !== ">")))) return undefined;
  SPLIT_SIGN.lastIndex = COMMAND_BRACE.lastIndex = state.index;
  if (SPLIT_SIGN.test(command)) return "GuardMe does not follow a line that goes on between '$', '<' or '>' and the bracket, quote or '$' behind it. Join the two lines.";
  return COMMAND_BRACE.test(command) ? "GuardMe does not follow '${ command; }' of bash 5.3. Write '$(command)'." : undefined;
}

const AFTER_PROCESS_ID = /(?:\\\n)*([{(['])/uy;
const PLAIN_PAIR = /^(?:\([^()'"`$\\]*\)|\{\w+\})/u;
const UNCLEAR_PAIR_REASON = "GuardMe cannot tell what starts behind '$$' here: between double quotes, inside '${…}' and in the brackets of a word, bash 3.2 reads the '$' before a bracket or quote alone, and later versions read '$$', the process id. Write '\\$\\$' for two '$' signs, or put the process id in a variable first.";

function consumeProcessId(command: string, state: ShellTokenizerState, separates: boolean): void {
  AFTER_PROCESS_ID.lastIndex = state.index + 2;
  const start = separates ? undefined : AFTER_PROCESS_ID.exec(command)?.[1];
  if (start && state.quote === '"' && state.braces.length === 0 && PLAIN_PAIR.test(command.slice(state.index + 2))) {
    state.current += "$";
    state.index += 1;
    return;
  }
  if (start && (start !== "'" || !state.quote)) state.error = UNCLEAR_PAIR_REASON;
  state.current += "$$";
  state.index += 2;
}

const UNCLEAR_BRACE_REASON = "GuardMe cannot tell where this '${…}' ends: bash 3.2 ends it at another place than later versions, for example at a '}' inside a '$(…)' or '$((…))' in it. Put that part in a variable first.";

function compareBraceEnd(command: string, state: ShellTokenizerState): void {
  const end = oldPairEnd(command, (state.braceStart ?? 0) + 2, "{");
  if (end === state.index + 1) return;
  if (state.braces[0] === '"') state.quoteEnd = oldPairEnd(command, end, '"');
  else state.error = UNCLEAR_BRACE_REASON;
}

const OLD_CLOSERS: Readonly<Record<string, string>> = { "{": "}", "(": ")", "[": "]" };
const MAX_OLD_PAIR_NESTING = 200;

function oldPairEnd(command: string, index: number, open: string, escapes = true, nesting = 0): number {
  if (nesting > MAX_OLD_PAIR_NESTING) return Infinity;
  const close = OLD_CLOSERS[open] ?? open;
  let depth = 1;
  let afterDollar = false;
  while (index < command.length) {
    const character = command[index] ?? "";
    const dollar: boolean = afterDollar;
    afterDollar = character === "$";
    if (character === "\\" && escapes) {
      afterDollar = command[index + 1] === "\n" && dollar;
      index += 1;
    } else if (character === "\x01" || character === "\x7f") {
      afterDollar = dollar;
    } else if (character === close) {
      depth -= 1;
      if (depth === 0) return index + 1;
    } else if (close !== open && character === open && (open !== "{" || dollar)) {
      depth += 1;
    } else if (oldPairStartsNested(open, close, character, dollar)) {
      index = oldPairEnd(command, index + 1, character, character !== "'" || dollar, nesting + 1);
      continue;
    }
    index += 1;
  }
  return Infinity;
}

function oldPairStartsNested(open: string, close: string, character: string, dollar: boolean): boolean {
  if (close !== open) return "'\"`".includes(character);
  return open === '"' && (character === "`" || (dollar && "({[".includes(character)));
}

function isBalanced(text: string): boolean {
  let depth = 0;
  for (const [part] of text.matchAll(/\\.|'[^']*'|"(?:\\.|[^"\\])*"|['"()]/gsu)) {
    if (part === "(") depth += 1;
    if (part === ")") depth -= 1;
    if (depth < 0 || part === "'" || part === '"') return false;
  }
  return depth === 0;
}

function consumeShellOperatorToken(command: string, state: ShellTokenizerState, character: string): boolean {
  const start = state.index;
  if (character === "<" || character === ">" || (character === "&" && command[start + 1] === ">")) {
    consumeShellRedirect(command, state);
    return true;
  }
  if (!";&|()".includes(character)) return false;
  if (character === "(" && (state.negated > 0 || isNegatedGroup(state))) state.negated += 1;
  if (character === ")" && state.negated > 0) {
    state.negated -= 1;
    if (state.negated === 0 && /^(?:\\\n)*#/u.test(command.slice(start + 1))) state.error = NEGATED_GROUP_REASON;
  }
  pushShellTokenizerCurrent(state);
  const operator = readShellOperatorToken(command, start);
  state.tokens.push({ value: operator, role: "word", start, end: start + operator.length, dynamic: false, syntax: true });
  state.index += operator.length;
  return true;
}

const FD_LIKE_WORD = /^(?:\d+|\{[a-zA-Z_]\w*\})$/u;

function consumeShellRedirect(command: string, state: ShellTokenizerState): void {
  const start = state.index;
  const descriptor = command[start] !== "&" && !state.quotedWord && FD_LIKE_WORD.test(state.current) ? state.start : undefined;
  if (descriptor !== undefined && command.slice(descriptor, start) !== state.current) {
    state.error = "Ambiguous continued shell redirection descriptor.";
    return;
  }
  if (descriptor === undefined) pushShellTokenizerCurrent(state);
  const operator = readRedirectOperator(command, descriptor ?? start);
  if (!operator || "error" in operator) {
    state.error = operator && "error" in operator ? operator.error : "Invalid shell redirection.";
    return;
  }
  clearShellTokenizerCurrent(state);
  state.tokens.push({ value: operator.token, role: "redirect", start: descriptor ?? start, end: operator.nextIndex, dynamic: false });
  state.index = operator.nextIndex;
}

const MULTI_CONTROL_OPERATORS = ["&&", "||", "|&", ";;&", ";;", ";&"];

function readShellOperatorToken(command: string, index: number): string {
  return MULTI_CONTROL_OPERATORS.find((operator) => command.startsWith(operator, index)) ?? command[index] ?? "";
}

function pushShellTokenizerCurrent(state: ShellTokenizerState): void {
  if (state.start === undefined) return;
  const value = state.current;
  const syntax = !state.quotedWord && (SHELL_LEADING_CONTROL_WORDS.has(value) || SHELL_COMMAND_POSITION_BOUNDARY_TOKENS.has(value) || SHELL_CLOSING_SEGMENT_BOUNDARY_TOKENS.has(value));
  const dynamic = !syntax && state.dynamic;
  if (!state.quotedWord && value === "[[" && (state.tokens.length === 0 || state.tokens.at(-1)?.syntax === true)) state.conditional = true;
  if (!state.quotedWord && value === "]]") state.conditional = false;
  state.tokens.push({
    value, role: "word", start: state.start, end: state.index, dynamic,
    ...(syntax ? { syntax: true } : {}),
    ...(dynamic && !state.otherExpansion && state.substitutionSpans ? { substitutionSpans: state.substitutionSpans } : {}),
    ...(state.processSubstitutionEnd === state.index ? { processSubstitution: true } : {}),
    ...(state.groupPattern ? { groupPattern: true } : {}),
    ...(dynamic && !state.uncertainWordBoundary ? { singleWord: true } : {}),
  });
  clearShellTokenizerCurrent(state);
}

function clearShellTokenizerCurrent(state: ShellTokenizerState): void {
  state.start = undefined;
  state.current = "";
  state.quotedWord = false;
  state.dynamic = false;
  state.otherExpansion = undefined;
  state.substitutionSpans = undefined;
  state.uncertainWordBoundary = undefined;
  state.processSubstitutionEnd = undefined;
  state.groupPattern = undefined;
  state.patternStart = undefined;
}

function wordValues(tokens: readonly ShellWord[]): readonly string[] {
  return tokens.map(({ value }) => value);
}

function isShellQuote(character: string | undefined): character is ShellQuote {
  return character === '"' || character === "'";
}

function isShellWhitespace(character: string): boolean {
  return character.trim() === "";
}



function readAnsiCEscape(command: string, backslashIndex: number): { readonly value: string; readonly endIndex: number } {
  const escapeIndex = backslashIndex + 1;
  const escapedCharacter = command[escapeIndex];
  if (escapedCharacter === undefined) {
    return { value: "\\", endIndex: backslashIndex };
  }

  const simple = ANSI_C_SIMPLE_ESCAPES[escapedCharacter];
  if (simple !== undefined) {
    return { value: simple, endIndex: escapeIndex };
  }

  if (escapedCharacter === "x") {
    return readHexEscape(command, escapeIndex, 2);
  }
  if (escapedCharacter === "u") {
    return readHexEscape(command, escapeIndex, 4);
  }
  if (escapedCharacter === "U") {
    return readHexEscape(command, escapeIndex, 8);
  }
  if (isAsciiOctalDigit(escapedCharacter)) {
    return readOctalEscape(command, escapeIndex);
  }
  if (escapedCharacter === "c" && command[escapeIndex + 1]) {
    return { value: String.fromCodePoint((command.codePointAt(escapeIndex + 1) ?? 64) & 0x1f), endIndex: escapeIndex + 1 };
  }

  return { value: `\\${escapedCharacter}`, endIndex: escapeIndex };
}

function readHexEscape(command: string, markerIndex: number, maxDigits: number): { readonly value: string; readonly endIndex: number } {
  let digits = "";
  let index = markerIndex + 1;
  while (digits.length < maxDigits && isAsciiHexDigit(command[index] ?? "")) {
    digits += command[index];
    index += 1;
  }
  if (digits.length === 0) {
    return { value: command.slice(markerIndex - 1, markerIndex + 1), endIndex: markerIndex };
  }
  return codePointEscapeValue(digits, 16, index - 1, command.slice(markerIndex - 1, index));
}

function readOctalEscape(command: string, firstDigitIndex: number): { readonly value: string; readonly endIndex: number } {
  let digits = "";
  let index = firstDigitIndex;
  while (digits.length < 3 && isAsciiOctalDigit(command[index] ?? "")) {
    digits += command[index];
    index += 1;
  }
  return codePointEscapeValue(digits, 8, index - 1, command.slice(firstDigitIndex - 1, index));
}

function codePointEscapeValue(
  digits: string,
  radix: number,
  endIndex: number,
  fallbackValue: string,
): { readonly value: string; readonly endIndex: number } {
  const codePoint = Number.parseInt(digits, radix);
  try {
    return { value: String.fromCodePoint(codePoint), endIndex };
  } catch {
    return { value: fallbackValue, endIndex };
  }
}

interface InvocationClassification {
  readonly classification: SegmentClassification;
  readonly redirectOnlyDanger?: true;
}

interface InvocationEffects {
  readonly source: SelectedInspection;
  readonly startupReview?: string;
  readonly segmentId: number;
  readonly child: boolean;
  readonly substitution: boolean;
  readonly checkedSubstitutions?: ReadonlyMap<number, number>;
  readonly pendingArguments: boolean;
  readonly runtimeArguments?: RuntimeArguments;
  readonly splitsCommand: boolean;
  readonly fileNamesPiped: boolean;
  readonly unresolvedWrapper?: string;
}

function classifyInvocation(command: string, unit: ProjectedSegment, given: InvocationEffects): InvocationClassification {
  const takesIds = takesProcessIds(unit);
  const { runtimeArguments: _ids, ...withoutIds } = given;
  const effects: InvocationEffects = takesIds ? withoutIds : given;
  const { source, segmentId, child, runtimeArguments } = effects;
  const rawCommand = unit.originalText;
  const copyDestination = hasFixedCopyDestination(unit, runtimeArguments);
  const context = createSegmentClassificationContext(rawCommand, unit, source, copyDestination, !child && unit.namesStay === true, command);
  const carrier = hasExecutableSegmentContext(context) ? classifyInvocationCarrier(context, effects.splitsCommand) : noExecutableClassification(rawCommand);
  const redirects = redirectClassification(unit, hasExecutableSegmentContext(context));
  const uncertainWords = (child ? uncertainArguments(command, unit, source, carrier.pathAccesses, effects) : [])
    .filter(({ runtimeOperand }) => !takesIds || runtimeOperand === undefined);
  const { kinds, blocksInspection } = unresolvedChildInputs(carrier, child ? redirects : undefined, effects, uncertainWords, copyDestination);
  const known = child ? knownChildOperandEffects(carrier, unit.effectiveWords, uncertainWords) : carrier;
  const owned = ownPathEffects(withFindReadScope(known, carrier, uncertainWords), segmentId, 0);
  const classified = redirects ? aggregateClassifications(rawCommand, [withPriority(owned), withPriority(ownPathEffects(redirects, segmentId, owned.pathAccesses.length))]) : owned;
  const { classification: withInputs, counted } = classifyRuntimeInputs(classified, unit, effects, kinds, uncertainWords);
  const denial = childSourceDenial(withInputs, blocksInspection, effects);
  if (denial) return { classification: withPriority(denial) };
  const review = reviewInvocationEffects(context, effects, kinds.length > 0 && !counted, classified.hardDenied);
  const redirectOnlyDanger = redirects?.dangerous && !carrier.dangerous && !carrier.requiresUserDecision && !classified.hardDenied;
  return {
    classification: withPriority(review ? { ...withInputs, review } : withInputs),
    ...(redirectOnlyDanger ? { redirectOnlyDanger: true } : {}),
  };
}

function reviewInvocationEffects(context: SegmentClassificationContext, effects: InvocationEffects, runtimeReview: boolean, hardDenied: boolean) {
  const capability = context.capability;
  const capabilityReview = !effects.splitsCommand && capability?.kind === "review" ? capability.reason : undefined;
  const credentialReview = context.namesCredential ? NAMES_CREDENTIAL_REVIEW : undefined;
  const reason = capabilityReview ?? effects.startupReview ?? credentialReview ?? (runtimeReview ? RUNTIME_CHILD_REVIEW : undefined);
  const review = invocationReview(effects.source, reason, hardDenied);
  return review && capabilityReview ? { ...review, reason: capabilityReview, needsPerson: true as const } : review;
}

function classifyRuntimeInputs(
  classified: CommandClassification, unit: ProjectedSegment, effects: InvocationEffects,
  kinds: ReturnType<typeof unresolvedChildInputs>["kinds"], uncertainWords: ReturnType<typeof uncertainArguments>,
) {
  const { runtimeArguments, segmentId } = effects;
  const runtimeOperands = (runtimeArguments !== undefined && runtimeArguments !== "unresolved") || uncertainWords.some(({ runtimeOperand }) => runtimeOperand !== undefined);
  const unchecked = runtimeOperands && !runtimeOperandsAreOnlyData(unit, runtimeArguments);
  const counted = unchecked && countsListedFiles(unit, effects);
  const uncheckedRuntimeOperands = counted ? "counted" as const : true as const;
  const classification = kinds.length ? { ...classified, unresolvedChildren: kinds.map((kind) => ({ segmentId, kind })),
    ...(unchecked ? { uncheckedRuntimeOperands } : {}) } : classified;
  return { classification, counted };
}

function hasFixedCopyDestination(unit: ProjectedSegment, runtimeArguments: RuntimeArguments | undefined): boolean {
  const [name, terminator] = unit.argv;
  return runtimeArguments === "append-one" && name === "cp" && terminator === "--" &&
    unit.argv.length === 3 && !unit.effectiveWords[2]?.dynamic;
}

function takesProcessIds(unit: ProjectedSegment): boolean {
  return unit.directExecutable && (unit.argv[0] === "kill" || unit.argv[0] === "/bin/kill");
}

function runtimeOperandsAreOnlyData(unit: ProjectedSegment, runtimeArguments: RuntimeArguments | undefined): boolean {
  if (!unit.directExecutable) return false;
  if (unit.argv[0] === "echo") return true;
  const [name, list, patternFlag, , terminator, path] = unit.argv;
  if (runtimeArguments === "append" || runtimeArguments === "append-one" || unit.argv.length !== 6) return false;
  if (name !== "grep" || list !== "-l" || patternFlag !== "-e" || terminator !== "--" || !path || !isAbsolute(path)) return false;
  return unit.effectiveWords.every((word: ProgramWord, index) => index === 3 ? word.runtimeOperand !== undefined : !word.dynamic);
}

function countsListedFiles(unit: ProjectedSegment, { runtimeArguments, fileNamesPiped }: InvocationEffects): boolean {
  const fromInput = runtimeArguments !== undefined || unit.effectiveWords.some(({ runtimeOperand }: ProgramWord) => runtimeOperand === "stdin");
  return unit.directExecutable && onlyCounts(unit.effectiveWords) && (fileNamesPiped || !fromInput);
}

function childSourceDenial(classified: CommandClassification, blocksInspection: boolean, effects: InvocationEffects): CommandClassification | undefined {
  const { source, unresolvedWrapper } = effects;
  if (source.kind !== "error" && !blocksInspection) return undefined;
  let reason = source.kind === "error" ? source.reason : UNKNOWN_CHILD_REASON;
  if (source.kind !== "error" && unresolvedWrapper) reason = `Command wrapper '${unresolvedWrapper}': ${reason}`;
  if (source.kind !== "error" && classified.dangerous && !classified.hardDenied) {
    reason = `${reason} Visible command: ${classified.reason}`;
  }
  return classified.hardDenied ? { ...classified, inspectionError: "source" } : unresolvedSource(classified, reason);
}

function invocationReview(source: SelectedInspection, startupReview: string | undefined, hardDenied: boolean): CommandClassification["review"] {
  if (hardDenied) return undefined;
  const partialProgram = "parts" in source ? source.reviewReason : undefined;
  const reason = source.kind === "review" ? source.reason : partialProgram ?? startupReview;
  return reason ? { mode: "once", reason, ...(partialProgram ? { checksVisibleCode: true } : {}) } : undefined;
}

function ownPathEffects(classified: UnownedClassification, segmentId: number, offset: number): CommandClassification {
  const pathAccesses = classified.pathAccesses.map(({ word: _word, ...access }, index) => ({ ...access, segmentId, accessId: offset + index }));
  const actions = uniquePolicyActions([...classified.actions, ...pathAccesses.map(({ action }) => action)]);
  return { ...classified, actions, pathAccesses };
}

function uncertainArguments(command: string, unit: ProjectedSegment, source: SelectedInspection,
  paths: readonly UnownedPathEffect[], { checkedSubstitutions: checked, substitution }: InvocationEffects): readonly ProgramWord[] {
  if (unit.tokens.some(({ arithmeticCarrier }) => arithmeticCarrier)) return [];
  const name = basename(unit.argv[0] ?? "").toLowerCase();
  const templateCarrier = name === "find" || name === "xargs";
  const reviewed = reviewedProgramWords(unit, source);
  const onlyText = substitution && takesOnlyText(unit);
  return unit.effectiveWords.filter((word: ProgramWord) => isUncertainChildWord(word) &&
    !(onlyText && word.runtimeOperand === undefined) &&
    !(templateCarrier && isLiteralRuntimeTemplate(command, word)) &&
    !reviewed.some(({ start, end }) => start === word.start && end === word.end) &&
    !isInspectedSubstitutionArgument(word, paths, checked));
}

const TEXT_COMMANDS: ReadonlySet<string> = new Set(["basename", "dirname", "echo"]);
const LOOKUP_COMMANDS: ReadonlySet<string> = new Set(["type", "which"]);

function takesOnlyText(unit: ProjectedSegment): boolean {
  const [name, first] = unit.effectiveWords;
  if (!unit.directExecutable || !name || name.dynamic) return false;
  if (TEXT_COMMANDS.has(name.value) || LOOKUP_COMMANDS.has(name.value)) return true;
  const isFixed = first !== undefined && !first.dynamic;
  if (name.value === "printf") return isFixed && first.value !== "-v";
  return name.value === "command" && isFixed && (first.value === "-v" || first.value === "-V");
}

function reviewedProgramWords(unit: ProjectedSegment, source: SelectedInspection): readonly ShellWord[] {
  if (!("parts" in source) || !source.reviewReason) return [];
  const program = unit.programSource;
  if (program.kind === "shell") return [program.word];
  if (program.kind === "inline") return program.words;
  const runner = unit.runnerInterpreter?.source;
  return runner?.kind === "inline" ? runner.words : [];
}

function isInspectedSubstitutionArgument(word: ShellLexeme, paths: readonly UnownedPathEffect[], checked: ReadonlyMap<number, number> | undefined): boolean {
  if (!checked || !word.substitutionSpans?.every(({ start, end }) => checked.get(start) === end)) return false;
  return !paths.some((effect) => effectUsesWord(effect, word));
}

function isUncertainChildWord(word: ProgramWord): boolean {
  return word.runtimeOperand !== undefined || (word.dynamic && !word.processSubstitution && !isLiteralHomePath(word.value));
}

function knownChildOperandEffects(classified: UnownedClassification, words: readonly ShellWord[], uncertainWords: readonly ShellWord[]): UnownedClassification {
  const unresolved = new Set([...uncertainWords, ...words.filter(({ processSubstitution }) => processSubstitution)]);
  if (!unresolved.size) return classified;
  const isKnown = (effect: PathOperand) => effect.word === undefined
    ? ![...unresolved].some((word) => effectUsesWord(effect, word))
    : effect.word === null || !unresolved.has(effect.word);
  const pathAccesses = classified.pathAccesses.filter(isKnown);
  const operandPaths = new Set(classified.pathAccesses.map(({ rawPath }) => rawPath));
  const knownPaths = new Set(pathAccesses.map(({ rawPath }) => rawPath));
  const targetPaths = classified.targetPaths.filter((rawPath) => knownPaths.has(rawPath) || (!operandPaths.has(rawPath) && isKnown({ rawPath })));
  return { ...classified, pathAccesses, targetPaths };
}

function withFindReadScope(known: UnownedClassification, carrier: UnownedClassification, uncertainWords: readonly ProgramWord[]): UnownedClassification {
  const action = carrier.primaryAction;
  if (uncertainWords.length === 0 || (carrier.kind !== "read" && carrier.commandName !== "ls") ||
    (action !== "read" && action !== "list")) return known;
  const paths = uncertainWords.flatMap((word) => {
    const origin = word.runtimeOperand;
    if (!origin || origin === "stdin" || !carrier.pathAccesses.some((effect) => effectUsesWord(effect, word))) return [];
    return origin.findRoots;
  });
  if (!paths.length) return known;
  return { ...known, targetPaths: [...known.targetPaths, ...paths], pathAccesses: [...known.pathAccesses, ...pathAccessesForAction(paths, action)] };
}

function unresolvedChildInputs(carrier: UnownedClassification, redirects: UnownedClassification | undefined,
  { pendingArguments, runtimeArguments }: InvocationEffects, uncertainWords: readonly ProgramWord[], copyDestination: boolean): {
  readonly kinds: readonly ChildInputKind[]; readonly blocksInspection: boolean;
} {
  const kinds = new Set<ChildInputKind>();
  if (pendingArguments || (runtimeArguments !== undefined && !copyDestination)) kinds.add("arguments");
  if (copyDestination) kinds.add("destination");
  const unresolvedRedirect = redirects?.pathAccesses.some(({ unresolvedRedirect }) => unresolvedRedirect) ?? false;
  if (unresolvedRedirect) kinds.add("destination");
  for (const word of uncertainWords) {
    const destination = carrier.pathAccesses.some((effect) => effect.action !== "read" && effect.action !== "list" && effectUsesWord(effect, word));
    kinds.add(destination ? "destination" : "arguments");
  }
  return { kinds: [...kinds], blocksInspection: pendingArguments || unresolvedRedirect || uncertainWords.some(({ runtimeOperand }) => !runtimeOperand) };
}

function effectUsesWord(effect: PathOperand, word: ShellWord): boolean {
  return effect.word === undefined ? effect.rawPath === word.value || word.value.endsWith(`=${effect.rawPath}`) : effect.word === word;
}

function classifyInvocationCarrier(context: ExecutableSegmentClassificationContext, splitEnvironment: boolean): UnownedClassification {
  const guarded = splitEnvironment ? undefined : classifyPreWrapperSegment(context);
  if (guarded) return guarded;
  const wrapper = unshareBoundaryClassification(context.rawCommand, context.commandName, context.args);
  const classified = wrapper ?? classifyPostWrapperSegment(context) ?? genericShellClassification(context);
  return !splitEnvironment && listsEnvironment(context) ? { ...classified, listsEnvironment: true } : classified;
}

function listsEnvironment({ commandName, capability, envDumpLiteralAccess }: ExecutableSegmentClassificationContext): boolean {
  return capability?.kind === "environment" || envDumpLiteralAccess || commandName === "env";
}

function sedCallOf(words: readonly ShellWord[], sourceText?: string): SedCall {
  return readSedCall(words.map(({ value, dynamic, start, end }) =>
    ({ value, dynamic, ...(sourceText !== undefined && end > start ? { raw: sourceText.slice(start, end) } : {}) })));
}

function createSegmentClassificationContext(rawCommand: string, unit: ProjectedSegment, source: SelectedInspection, runtimeCopyDestination: boolean, namesStay: boolean, sourceText?: string): SegmentClassificationContext {
  const [executable, ...argumentWords] = unit.effectiveWords;
  const commandName = executable?.value ? basename(executable.value).toLowerCase() : undefined;
  const args = wordValues(argumentWords);
  const sed = commandName === "sed" ? sedCallOf(argumentWords, sourceText) : undefined;
  const operands = sed
    ? uniqueStrings([...sed.inputs, ...sed.files, ...sed.reads, ...sed.writes]).map((rawPath) => ({ rawPath, word: argumentWords.find(({ value }) => value === rawPath) }))
    : invocationPathOperands(commandName, args, argumentWords);
  const targetPaths = operands.map(({ rawPath }) => rawPath);
  const credentialAccess = targetPaths.some(isCredentialLikePath);
  const inspectedCode = "parts" in source && !source.shell ? source.parts.map(({ text }) => text) : [];
  const writes = unit.invocation.redirects.filter(({ operator, target }) => operator.includes(">") && !isNullOutputSink(target.value)).map(({ target }) => target.value);
  const words = withoutNameWords(commandName, args, namesStay, writes).filter((arg) => !inspectedCode.includes(arg));
  const literals = credentialScanArgs(commandName, words, isGrepCommand(commandName)).filter(containsCredentialLikeLiteral);
  const codeUses = new Set(inspectedCode.map(codeSecretUse));
  const capability = !sed && commandName ? commandCapability(commandName, argumentWords) : undefined;
  const searchedNames = namesStay && commandName === "find" && findOnlyLists(args) ? findNames(args).wanted.map((index) => args[index]) : [];
  return {
    rawCommand, commandName, args, operands, targetPaths, inputRedirectionTargets: [], credentialAccess, inspectedCode, runtimeCopyDestination,
    credentialLiteralAccess: !credentialAccess && (literals.length > 0 || codeUses.has("read")),
    namesCredential: codeUses.has("named"),
    credentialLiteral: literals[0], onlyListsNames: literals.length > 0 && literals.every((literal) => searchedNames.includes(literal)),
    cloudCliLiteralAccess: inspectedCode.some((code) => runsCloudCli(code, commandName)),
    envDumpLiteralAccess: inspectedCode.some((code) => containsEnvDumpLiteral(code, commandName)),
    environmentFileLiteralAccess: inspectedCode.some((code) => PROCESS_ENVIRONMENT_FILE.test(code)),
    ...(sed ? { sed } : {}),
    ...(capability ? { capability } : {}),
  };
}

function redirectClassification(unit: ProjectedSegment, executable: boolean): UnownedClassification | undefined {
  const pathAccesses = invocationFileAccesses(unit.invocation);
  if (!pathAccesses.length) return undefined;
  const inputPaths = pathAccesses.filter(({ action }) => action === "read").map(({ rawPath }) => rawPath);
  const writes = pathAccesses.filter(({ action, rawPath }) => action === "write" && !isNullOutputSink(rawPath)).map(({ rawPath }) => rawPath);
  const credentialAccess = inputPaths.some(isCredentialLikePath);
  const dangerous = isOutsideishMutation(writes);
  const hasWrite = pathAccesses.some(({ action: accessAction }) => accessAction === "write");
  const action = hasWrite && !credentialAccess ? "write" : "read";
  const risk = writes.length > 0 ? mutationRisk(writes) : "low";
  const result = classification({
    rawCommand: unit.originalText,
    primaryAction: action, kind: credentialAccess ? "hard-denied" : action, risk: credentialAccess ? "hard-denied" : risk,
    reason: credentialAccess ? "Credential-like file read detected in shell redirection." : "Shell redirection accesses a file.",
    matchedPatterns: [credentialAccess ? "credential-read" : "redirection"],
    targetPaths: uniqueStrings(pathAccesses.filter(({ unresolvedRedirect }) => !unresolvedRedirect).map(({ rawPath }) => rawPath)), pathAccesses,
    hardDenied: credentialAccess, dangerous: credentialAccess || dangerous, requiresUserDecision: dangerous && !credentialAccess, credentialAccess,
  });
  const actions = uniquePolicyActions([...pathAccesses.map(({ action: accessAction }) => accessAction)]);
  return !inputPaths.length && !writes.length && executable ? { ...noExecutableClassification(unit.originalText), actions, pathAccesses, targetPaths: result.targetPaths } : { ...result, actions };
}

function invocationFileAccesses(invocation: InvocationWords): readonly PathEffect[] {
  return invocation.redirects.flatMap((redirect) => {
    const effect = redirectEffect(redirect);
    if ("error" in effect || effect.kind !== "file" || redirect.target.processSubstitution) return [];
    const rawPath = redirect.target.value;
    const literalHomePath = isLiteralHomePath(rawPath);
    const unresolvedRedirect = !rawPath || (redirect.target.dynamic && !literalHomePath);
    const target = { rawPath, fileRedirect: true as const, ...(unresolvedRedirect ? { unresolvedRedirect } : {}) };
    return [...(effect.read ? [{ ...target, action: "read" as const }] : []), ...(effect.write ? [{ ...target, action: "write" as const }] : [])];
  });
}

function hasExecutableSegmentContext(context: SegmentClassificationContext): context is ExecutableSegmentClassificationContext {
  return typeof context.commandName === "string" && context.commandName !== "";
}

function noExecutableClassification(rawCommand: string): CommandClassification {
  return { ...classification({
    rawCommand,
    kind: "shell",
    primaryAction: "shell",
    risk: "low",
    reason: "No executable found.",
    matchedPatterns: [],
    targetPaths: [],
    hardDenied: false,
    dangerous: false,
    requiresUserDecision: false,
  }), pathAccesses: [] };
}

function classifyPreWrapperSegment(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (TEST_COMMANDS.has(context.commandName)) {
    return shellTestClassification(context);
  }
  if (isDynamicExecutableName(context.commandName)) {
    return segmentClassification(context, {
      kind: "dangerous",
      primaryAction: "shell",
      risk: "dangerous",
      reason: DYNAMIC_EXECUTABLE_REASON,
      matchedPatterns: [context.commandName],
      hardDenied: false,
      dangerous: true,
      requiresUserDecision: true,
    });
  }
  if (CLOUD_CLI_COMMANDS.has(context.commandName)) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: `Cloud CLI '${context.commandName}' is always denied by GuardMe.`,
      matchedPatterns: [context.commandName],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
    });
  }
  if (context.cloudCliLiteralAccess) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: "Inline code invokes a cloud CLI that GuardMe always denies.",
      matchedPatterns: ["cloud-cli-inline-code"],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
    });
  }
  if (context.capability?.kind === "deny") {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: context.capability.reason,
      matchedPatterns: [`${context.commandName} capability`],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
    });
  }
  if (context.environmentFileLiteralAccess) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "read",
      risk: "hard-denied",
      reason: "Inline code reads process environment variables, which may contain secrets.",
      matchedPatterns: ["env-dump-inline-code"],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
      credentialAccess: true,
    });
  }
  return undefined;
}

function shellTestClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  return segmentClassification(context, {
    kind: "list",
    primaryAction: "list",
    risk: context.credentialAccess ? "dangerous" : "low",
    reason: "Shell test inspects path existence or metadata.",
    matchedPatterns: [context.commandName],
    pathAccesses: [
      ...context.operands.map((operand) => ({ ...operand, action: "list" as const, existenceOnly: true })),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
    hardDenied: false,
    dangerous: context.credentialAccess,
    requiresUserDecision: context.credentialAccess,
    credentialAccess: context.credentialAccess,
  });
}

function classifyPostWrapperSegment(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  return (
    classifyGuardedSegment(context) ??
    classifyMutationSegment(context) ??
    classifyReadListSegment(context) ??
    classifyAmbiguousSegment(context)
  );
}

function classifyGuardedSegment(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (context.commandName === "curl") {
    return curlClassification(context);
  }
  if (context.commandName === "shasum" && context.args.some(isChecksumCheckOption)) {
    return segmentClassification(context, {
      kind: "dangerous",
      primaryAction: "read",
      risk: "dangerous",
      reason: "Checksum manifests can name additional unreviewed files; an exact allowCommands rule or user approval is required.",
      matchedPatterns: ["shasum --check"],
      hardDenied: false,
      dangerous: true,
      requiresUserDecision: true,
    });
  }
  const diskReason = hardDeniedDiskReason(context.commandName, context.args);
  if (diskReason) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: diskReason,
      matchedPatterns: [context.commandName],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
    });
  }
  if (context.commandName === "dd") {
    return filesystemMutationClassification(context, "write", "dd copies between file operands.", [context.commandName]);
  }
  return credentialReadClassification(context) ?? classifyGuardedUtility(context);
}

function credentialReadClassification(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (context.credentialAccess && isReadLikeCommand(context.commandName)) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "read",
      risk: "hard-denied",
      reason: `Credential-like file read detected${credentialOperandLabel(context.targetPaths.find(isCredentialLikePath))}.`,
      matchedPatterns: ["credential-read"],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
      credentialAccess: true,
    });
  }
  if (context.credentialLiteralAccess) {
    const { onlyListsNames } = context;
    return segmentClassification(context, {
      kind: onlyListsNames ? "dangerous" : "hard-denied",
      primaryAction: onlyListsNames ? "list" : "read",
      risk: onlyListsNames ? "dangerous" : "hard-denied",
      reason: `Credential-like file reference detected in shell command${credentialOperandLabel(context.credentialLiteral)}.`,
      matchedPatterns: ["credential-literal"],
      hardDenied: !onlyListsNames,
      dangerous: true,
      requiresUserDecision: onlyListsNames,
      credentialAccess: !onlyListsNames,
    });
  }
  return undefined;
}

function classifyGuardedUtility(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (publishesPackage(context.commandName, context.args)) {
    return segmentClassification(context, {
      kind: "dangerous",
      primaryAction: "shell",
      risk: "dangerous",
      reason: "Publishes a package to a registry, which cannot be taken back. A run with '--dry-run' publishes nothing.",
      matchedPatterns: [`${context.commandName} publish`],
      hardDenied: false,
      dangerous: true,
      requiresUserDecision: true,
    });
  }
  const pushDanger = context.commandName === "git" ? overwritingPush(context.args) : undefined;
  if (pushDanger) {
    return segmentClassification(context, {
      kind: "dangerous",
      primaryAction: "shell",
      risk: "dangerous",
      reason: pushDanger,
      matchedPatterns: ["git push"],
      hardDenied: false,
      dangerous: true,
      requiresUserDecision: true,
    });
  }
  const awkOutputs = context.commandName === "awk" ? awkOutputFiles(context.args) : [];
  if (awkOutputs.length > 0) {
    return segmentClassification(context, {
      kind: "read",
      primaryAction: "read",
      risk: outsideishTargetPresent(awkOutputs) ? "medium" : "low",
      reason: "awk writes the files its program names.",
      matchedPatterns: ["awk"],
      hardDenied: false,
      dangerous: false,
      requiresUserDecision: false,
      pathAccesses: [
        ...operandEffects(context.operands.filter(({ rawPath }) => !awkOutputs.includes(rawPath)), "read"),
        ...awkOutputs.map((rawPath) => ({ rawPath, action: "write" as const })),
        ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
      ],
    });
  }
  const archive = ARCHIVE_TOOLS.has(context.commandName) ? archiveCall(context.commandName, context.args) : undefined;
  if (archive) {
    return archiveClassification(context, archive);
  }
  const effects = utilityEffects(context.commandName, context.args);
  return effects?.length ? utilityClassification(context, effects) : undefined;
}

const ARCHIVE_TOOLS: ReadonlySet<string> = new Set(["tar", "gtar", "bsdtar", "unzip", "zipinfo", "zip", "7z", "7za", "7zr", "7zz", "jar", "cpio", "pax", "ditto", "unrar", "unar", "busybox", "toybox"]);

function archiveEffects(call: ArchiveCall): readonly PathEffect[] {
  const read = (rawPath: string): PathEffect => ({ rawPath, action: "read" });
  const write = (rawPath: string): PathEffect => ({ rawPath, action: "write" });
  const inFolder = (name: string) => call.folder === undefined || name.startsWith("/") ? name : `${stripTrailingSlashes(call.folder)}/${name}`;
  const archive = call.archive === undefined || (call.kind !== "create" && /[*?[]/u.test(call.archive)) ? [] : [call.archive];
  const picks = call.patternPicks ? [] : call.picks.map(inFolder);
  const plan: TreePlan = { kind: "archive", followsLinks: call.followsLinks, ...(call.excludes.length > 0 ? { excludes: call.excludes } : {}) };
  const inputAction = call.moves ? "move" as const : "read" as const;
  if (call.kind === "create") return [...archive.map(write), ...call.inputs.map((rawPath) => ({ rawPath, action: inputAction, ...(call.recursive ? { tree: plan } : {}) }))];
  if (call.kind === "list") return archive.map(read);
  return [...archive.map(read), ...(call.folder === undefined || call.toStdout ? [] : [write(call.folder)]), ...picks.map(call.toStdout ? read : write)];
}

function archiveClassification(context: ExecutableSegmentClassificationContext, call: ArchiveCall): UnownedClassification {
  const effects = archiveEffects(call);
  const known = context.commandName === "unzip" ? effects.filter(({ rawPath }) => !isNamedByValue(rawPath)) : effects;
  const written = known.filter(({ action }) => action !== "read").map(({ rawPath }) => rawPath);
  const primaryAction = written.length > 0 || call.kind !== "list" && !call.toStdout ? "write" : "read";
  const dangerous = context.credentialAccess || isOutsideishMutation(written);
  const fileRisk = written.length > 0 ? mutationRisk(written) : "low";
  return segmentClassification(context, {
    kind: primaryAction,
    primaryAction,
    risk: context.credentialAccess ? "dangerous" : fileRisk,
    reason: `${context.commandName} archives or extracts file operands.`,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous,
    requiresUserDecision: dangerous,
    credentialAccess: context.credentialAccess,
    targetPaths: uniqueStrings(known.map(({ rawPath }) => rawPath)),
    pathAccesses: [...known, ...pathAccessesForAction(context.inputRedirectionTargets, "read")],
  });
}

function editsInPlace(args: readonly string[]): boolean {
  return args.some((arg) => arg === "--in-place" || arg.startsWith("--in-place=") || /^-[A-Za-z]*i/u.test(arg));
}

function sedClassification(context: ExecutableSegmentClassificationContext, sed: SedCall): UnownedClassification {
  const inPlace = editsInPlace(context.args);
  const named = new Set([...sed.reads, ...sed.writes]);
  const worked = context.operands.filter(({ rawPath }) => sed.inputs.includes(rawPath) && !named.has(rawPath));
  const edited = inPlace ? worked.map(({ rawPath }) => rawPath) : [];
  const action = inPlace ? "edit" : "read";
  return segmentClassification(context, {
    kind: action,
    primaryAction: action,
    risk: inPlace ? mutationRisk(edited) : "low",
    reason: inPlace ? "In-place sed edit detected." : "sed reads or writes the files its script names.",
    matchedPatterns: inPlace ? ["sed -i"] : ["sed"],
    hardDenied: false,
    dangerous: isOutsideishMutation(edited),
    requiresUserDecision: isOutsideishMutation(edited),
    pathAccesses: [
      ...operandEffects(worked, action),
      ...[...sed.files, ...sed.reads].map((rawPath) => ({ rawPath, action: "read" as const })),
      ...sed.writes.map((rawPath) => ({ rawPath, action: "write" as const })),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
  });
}

const PUBLISHERS: ReadonlySet<string> = new Set(["npm", "pnpm", "yarn", "bun", "cargo"]);

function publishesPackage(commandName: string, args: readonly string[]): boolean {
  if (!PUBLISHERS.has(commandName) || args.some((arg) => arg === "--dry-run" || arg === "-n" || arg === "--help" || arg === "-h")) return false;
  const words = commandArguments(commandName, args);
  return words[0] === "publish" || (commandName === "yarn" && words[0] === "npm" && commandArguments("yarn", words.slice(1))[0] === "publish");
}

function utilityClassification(context: ExecutableSegmentClassificationContext, effects: readonly UtilityAccess[]): UnownedClassification {
  return segmentClassification(context, {
    kind: "shell",
    primaryAction: "shell",
    risk: outsideishTargetPresent(context.targetPaths) ? "medium" : "low",
    reason: `${context.commandName} changes or reads the files it names.`,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: false,
    requiresUserDecision: false,
    pathAccesses: [...effects.map(({ rawPath, action, tree }) => ({ rawPath, action, ...(tree ? { tree } : {}) })), ...pathAccessesForAction(context.inputRedirectionTargets, "read")],
  });
}

function curlClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  const access = curlFileAccess(context.args);
  const inputAction = access.reads.length > 0 ? "read" : "shell";
  const primaryAction = access.writes.length > 0 ? "write" : inputAction;
  const credential = context.credentialAccess || context.credentialLiteralAccess;
  const dangerous = Boolean(access.reviewReason) || (primaryAction === "write" && isOutsideishMutation(access.writes.filter((path) => !isNullOutputSink(path))));
  const unprotectedKind = dangerous ? "dangerous" : primaryAction;
  const unprotectedRisk = dangerous ? "dangerous" : "low";
  return segmentClassification(context, {
    kind: credential ? "hard-denied" : unprotectedKind,
    primaryAction,
    risk: credential ? "hard-denied" : unprotectedRisk,
    reason: credential ? "Credential-like file access detected in curl command." : access.reviewReason ?? "curl command with explicit local file operands checked by path policy.",
    indirectFileReview: access.reviewReason,
    matchedPatterns: ["curl"],
    hardDenied: credential,
    dangerous: credential || dangerous,
    requiresUserDecision: dangerous && !credential,
    credentialAccess: credential,
  });
}

function classifyMutationSegment(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (context.commandName === "rm") {
    return rmCommandClassification(context);
  }
  if (context.commandName === "rmdir") {
    return deleteCommandClassification(context, "Directory deletion command detected.", ["rmdir"]);
  }
  if (context.commandName === "mv" || context.commandName === "rename") {
    return moveOrRenameClassification(context);
  }
  if (context.commandName === "rsync" && hasRsyncDeleteOption(context.args)) {
    return dangerousDeleteClassification(context, "rsync --delete may remove files and requires user approval.", ["rsync --delete"]);
  }
  if (context.commandName === "find" && context.args.includes("-delete")) {
    return dangerousDeleteClassification(context, "find -delete may remove files and requires user approval.", ["find -delete"]);
  }
  return classifyFilesystemMutationCommand(context);
}

function classifyFilesystemMutationCommand(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (COPY_COMMANDS.has(context.commandName) || context.commandName === "rsync") {
    return copyClassification(context);
  }
  if (ARCHIVE_COMMANDS.has(context.commandName)) {
    return packedFileClassification(context) ?? filesystemMutationClassification(context, "write", `${context.commandName} archives or extracts file operands.`, [context.commandName]);
  }
  if (WRITE_COMMANDS.has(context.commandName)) {
    return filesystemMutationClassification(context, "write", `${context.commandName} writes filesystem paths.`, [context.commandName]);
  }
  if (METADATA_EDIT_COMMANDS.has(context.commandName)) {
    return filesystemMutationClassification(context, "edit", `${context.commandName} mutates filesystem metadata.`, [context.commandName]);
  }
  if (context.sed && (editsInPlace(context.args) || context.sed.reads.length > 0 || context.sed.writes.length > 0)) {
    return sedClassification(context, context.sed);
  }
  if (context.commandName === "tee") {
    return filesystemMutationClassification(context, "write", "tee writes to file operands.", ["tee"]);
  }
  return undefined;
}

const PACKERS: Readonly<Record<string, { readonly unpacks: boolean; readonly suffix: string; readonly known: RegExp; readonly values: string }>> = {
  gzip: { unpacks: false, suffix: ".gz", known: /(?:\.gz|-gz|\.z|-z|_z|\.Z)$/u, values: "S" },
  gunzip: { unpacks: true, suffix: ".gz", known: /(?:\.gz|-gz|\.z|-z|_z|\.Z)$/u, values: "S" },
  xz: { unpacks: false, suffix: ".xz", known: /\.(?:xz|lzma)$/u, values: "STMFC" },
  unxz: { unpacks: true, suffix: ".xz", known: /\.(?:xz|lzma)$/u, values: "STMFC" },
  bzip2: { unpacks: false, suffix: ".bz2", known: /\.(?:bz2|bz)$/u, values: "" },
  bunzip2: { unpacks: true, suffix: ".bz2", known: /\.(?:bz2|bz)$/u, values: "" },
};
const PACKED_TAR = /\.(?:tgz|taz|txz|tlz|tbz2?|tz2)$/u;

function packedFileClassification(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  const tool = PACKERS[context.commandName];
  if (!tool) return undefined;
  const { unpacks, printsOnly, suffix, names } = packedFileOptions(context.args, tool);
  const unpackedName = (name: string) => {
    if (suffix !== undefined) return suffix !== "" && name.endsWith(suffix) ? name.slice(0, -suffix.length) : undefined;
    if (PACKED_TAR.test(name)) return name.replace(PACKED_TAR, ".tar");
    return tool.known.test(name) ? name.replace(tool.known, "") : undefined;
  };
  const made = printsOnly ? [] : names.flatMap((name) => (unpacks ? unpackedName(name) : `${name}${suffix ?? tool.suffix}`) ?? []);
  const action = printsOnly ? "read" as const : "write" as const;
  const written = printsOnly ? [] : [...names, ...made];
  const dangerous = context.credentialAccess || isOutsideishMutation(written);
  const fileRisk = printsOnly ? "low" : mutationRisk(written);
  return segmentClassification(context, {
    kind: action,
    primaryAction: action,
    risk: context.credentialAccess ? "dangerous" : fileRisk,
    reason: `${context.commandName} archives or extracts file operands.`,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous,
    requiresUserDecision: dangerous,
    credentialAccess: context.credentialAccess,
    targetPaths: uniqueStrings([...names, ...made]),
    pathAccesses: [...pathAccessesForAction(uniqueStrings([...names, ...made]), action), ...pathAccessesForAction(context.inputRedirectionTargets, "read")],
  });
}

function packedFileOptions(args: readonly string[], tool: typeof PACKERS[string]) {
  let unpacks = tool.unpacks;
  let printsOnly = false;
  let suffix: string | undefined;
  const names: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word.startsWith("--")) {
      const [option, value] = word.split("=", 2);
      switch (option) {
        case "--decompress": case "--uncompress": unpacks = true; break;
        case "--stdout": case "--to-stdout": case "--test": case "--list": printsOnly = true; break;
        case "--suffix": suffix = value ?? args[++index]; break;
        default: break;
      }
    } else if (word.startsWith("-") && word.length > 1) {
      const { flags, valueLetter, attached } = packedShortOptions(word, tool.values);
      unpacks ||= flags.includes("d");
      printsOnly ||= /[ctl]/u.test(flags);
      if (valueLetter === "S") suffix = attached || args[index + 1];
      const consumesNext = valueLetter !== undefined && !attached;
      index += Number(consumesNext);
    } else names.push(word);
  }
  return { unpacks, printsOnly, suffix, names };
}

function packedShortOptions(word: string, valueLetters: string) {
  const letters = word.slice(1);
  const valueAt = Array.from(letters).findIndex((letter) => valueLetters.includes(letter));
  return valueAt < 0 ? { flags: letters } : { flags: letters.slice(0, valueAt + 1), valueLetter: letters[valueAt], attached: letters.slice(valueAt + 1) };
}

function rmCommandClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  if (context.targetPaths.some(isGitPath)) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "delete",
      risk: "hard-denied",
      reason: "Deleting .git metadata is denied.",
      matchedPatterns: [".git-delete"],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
    });
  }
  if (isRecursiveForceRm(context.args)) {
    return segmentClassification(context, {
      kind: "dangerous",
      primaryAction: "delete",
      risk: "dangerous",
      reason: "Recursive force deletion requires coaching or user approval.",
      matchedPatterns: ["rm -rf"],
      hardDenied: false,
      dangerous: true,
      requiresUserDecision: true,
    });
  }
  return deleteCommandClassification(context, "File deletion command detected.", ["rm"]);
}

function moveOrRenameClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  const primaryAction: PolicyAction = context.commandName === "rename" || looksLikeRename(context.targetPaths) ? "rename" : "move";
  const actionLabel = primaryAction === "rename" ? "Rename" : "Move";
  const { sources, destination, mode } = context.commandName === "mv" && !context.runtimeCopyDestination ? copyCall("mv", context.args) : { sources: [], destination: undefined, mode: "auto" as const };
  const moved = new Set(destination === undefined ? [] : sources);
  const plan: TreePlan | undefined = destination === undefined ? undefined : { kind: "copy", destination, mode, followsLinks: false, wholeFolders: true, links: "kept" };
  return segmentClassification(context, {
    kind: primaryAction,
    primaryAction,
    risk: mutationRisk(context.targetPaths),
    reason: `${actionLabel} command detected.`,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: isOutsideishMutation(context.targetPaths),
    requiresUserDecision: isOutsideishMutation(context.targetPaths),
    pathAccesses: [
      ...context.operands.map((operand) => ({ ...operand, action: primaryAction, ...(plan && moved.has(operand.rawPath) ? { tree: plan } : {}) })),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
  });
}

function staticCopyCall(commandName: string, args: readonly string[]) {
  if (commandName === "rsync") return rsyncCall(args);
  if (commandName === "cp") return copyCall("cp", args);
  return undefined;
}

function lastCopyDestination(operands: readonly PathOperand[], destination: string): PathOperand | undefined {
  for (let index = operands.length - 1; index >= 0; index -= 1) {
    const operand = operands[index];
    if (operand?.rawPath === destination) return operand;
  }
  return undefined;
}

function copyClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  const reason = `${context.commandName} copies file operands.`;
  const { operands, runtimeCopyDestination } = context;
  const call = runtimeCopyDestination ? undefined : staticCopyCall(context.commandName, context.args);
  if (call?.destination !== undefined && call.sources.length > 0) return classifyCopyWithDestination(context, call, call.destination, reason);
  const destination = runtimeCopyDestination ? undefined : operands.at(-1);
  const targetDirectoryOption = context.args.some((arg) => arg === "-t" || arg.startsWith("--target-directory") || /^-[A-Za-z]*t/u.test(arg));
  if (!runtimeCopyDestination && (targetDirectoryOption || destination === undefined || operands.length < 2)) {
    return filesystemMutationClassification(context, "write", reason, [context.commandName]);
  }
  const destinations = destination ? [destination.rawPath] : [];
  const dangerous = context.credentialAccess || isOutsideishMutation(destinations);
  return segmentClassification(context, {
    kind: "write",
    primaryAction: "write",
    risk: context.credentialAccess ? "dangerous" : mutationRisk(destinations),
    reason,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous,
    requiresUserDecision: dangerous,
    credentialAccess: context.credentialAccess,
    pathAccesses: [
      ...operandEffects(destination ? operands.slice(0, -1) : operands, "read"),
      ...(destination ? [{ ...destination, action: "write" as const }] : []),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
  });
}

function filesystemMutationClassification(
  context: ExecutableSegmentClassificationContext,
  primaryAction: Extract<PolicyAction, "write" | "edit">,
  reason: string,
  matchedPatterns: readonly string[],
): UnownedClassification {
  const dangerous = context.credentialAccess || isOutsideishMutation(context.targetPaths);
  return segmentClassification(context, {
    kind: primaryAction,
    primaryAction,
    risk: context.credentialAccess ? "dangerous" : mutationRisk(context.targetPaths),
    reason,
    matchedPatterns,
    hardDenied: false,
    dangerous,
    requiresUserDecision: dangerous,
    credentialAccess: context.credentialAccess,
  });
}

function deleteCommandClassification(
  context: ExecutableSegmentClassificationContext,
  reason: string,
  matchedPatterns: readonly string[],
): UnownedClassification {
  return segmentClassification(context, {
    kind: "delete",
    primaryAction: "delete",
    risk: mutationRisk(context.targetPaths),
    reason,
    matchedPatterns,
    hardDenied: false,
    dangerous: isOutsideishMutation(context.targetPaths),
    requiresUserDecision: isOutsideishMutation(context.targetPaths),
  });
}

function dangerousDeleteClassification(
  context: ExecutableSegmentClassificationContext,
  reason: string,
  matchedPatterns: readonly string[],
): UnownedClassification {
  return segmentClassification(context, {
    kind: "dangerous",
    primaryAction: "delete",
    risk: "dangerous",
    reason,
    matchedPatterns,
    hardDenied: false,
    dangerous: true,
    requiresUserDecision: true,
  });
}

function classifyReadListSegment(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (GREP_COMMANDS.has(context.commandName) || READ_COMMANDS.has(context.commandName) || ADDITIONAL_READ_COMMANDS.has(context.commandName)) {
    return readCommandClassification(context);
  }
  if (context.commandName === "find" && findFollowsSymlinks(context.args)) {
    return segmentClassification(context, {
      kind: "dangerous",
      primaryAction: "list",
      risk: "dangerous",
      reason: "find -L follows symbolic links and may traverse outside the reviewed search root; an exact allowCommands rule or user approval is required.",
      matchedPatterns: ["find", "find -L"],
      hardDenied: false,
      dangerous: true,
      requiresUserDecision: true,
      credentialAccess: context.credentialAccess,
    });
  }
  if (LIST_COMMANDS.has(context.commandName)) {
    return segmentClassification(context, {
      kind: "list",
      primaryAction: "list",
      risk: context.credentialAccess ? "dangerous" : "low",
      reason: `${context.commandName} lists or discovers files.`,
      matchedPatterns: [context.commandName],
      ...(context.commandName === "cd" ? { pathAccesses: directoryChangePathAccesses(context) } : {}),
      hardDenied: false,
      dangerous: context.credentialAccess,
      requiresUserDecision: context.credentialAccess,
      credentialAccess: context.credentialAccess,
    });
  }
  return undefined;
}

function readCommandClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  return segmentClassification(context, {
    kind: "read",
    primaryAction: "read",
    risk: context.credentialAccess ? "dangerous" : "low",
    reason: `${context.commandName} reads file operands.`,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: context.credentialAccess,
    requiresUserDecision: context.credentialAccess,
    credentialAccess: context.credentialAccess,
  });
}

function classifyAmbiguousSegment(context: ExecutableSegmentClassificationContext): UnownedClassification | undefined {
  if (!looksDestructiveButAmbiguous(context.commandName, [...context.args, ...context.inspectedCode])) {
    return undefined;
  }
  return segmentClassification(context, {
    kind: "ambiguous",
    primaryAction: "shell",
    risk: "dangerous",
    reason: "Ambiguous destructive shell command requires user approval.",
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: true,
    requiresUserDecision: true,
  });
}

function genericShellClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  return segmentClassification(context, {
    kind: "shell",
    primaryAction: "shell",
    risk: outsideishTargetPresent(context.targetPaths) ? "medium" : "low",
    reason: "Generic shell command detected.",
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: false,
    requiresUserDecision: false,
  });
}

function segmentClassification(context: SegmentClassificationContext, options: SegmentClassificationOptions): UnownedClassification {
  const {
    targetPaths = context.targetPaths,
    pathAccesses = [
      ...operandEffects(context.operands, options.primaryAction),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
    ...classificationOptions
  } = options;
  return classification({ rawCommand: context.rawCommand, targetPaths, pathAccesses, ...classificationOptions });
}

function classification(options: ClassificationOptions): UnownedClassification {
  const {
    rawCommand,
    kind,
    primaryAction,
    risk,
    reason,
    matchedPatterns,
    targetPaths,
    hardDenied,
    dangerous,
    requiresUserDecision,
    credentialAccess = false,
  } = options;

  return {
    rawCommand,
    normalizedCommand: normalizeCommandText(rawCommand),
    kind,
    primaryAction,
    actions: [primaryAction],
    risk,
    commandName: matchedPatterns[0],
    hardDenied,
    dangerous,
    requiresUserDecision,
    reason,
    matchedPatterns,
    targetPaths,
    pathAccesses: options.pathAccesses ?? pathAccessesForAction(targetPaths, primaryAction),
    credentialAccess,
    ...(options.indirectFileReview ? { indirectFileReview: options.indirectFileReview } : {}),
  };
}

function directoryChangePathAccesses(context: ExecutableSegmentClassificationContext): readonly PathEffect[] {
  return [
    ...context.operands.map((operand) => ({ ...operand, action: "list" as const, directoryChange: true })),
    ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
  ];
}

function operandEffects(operands: readonly PathOperand[], action: PolicyAction): readonly UnownedPathEffect[] {
  return operands.map((operand) => ({ ...operand, action }));
}

function pathAccessesForAction(paths: readonly string[], action: PolicyAction): readonly PathEffect[] {
  return paths.map((rawPath) => ({ rawPath, action }));
}

function effectiveCandidates(command: string, unit: ProjectedSegment): readonly string[] {
  const words = unit.invocation.words;
  const submitted = words.slice(leadingControlCount(words));
  const candidates = [joinTokensAsRuleCommand(wordValues(submitted)), joinTokensAsRuleCommand(unit.argv)];
  if (!unit.expandedFunction) candidates.push(sourceSpelling(command, submitted));
  for (const position of unit.prefixPositions) {
    const suffix = words.slice(position);
    addEffectiveDenySpellings(candidates, wordValues(suffix), suffix, unit.expandedFunction ? undefined : command);
  }
  return candidates.filter((candidate): candidate is string => Boolean(candidate));
}

function addEffectiveDenySpellings(candidates: (string | undefined)[], values: readonly string[], words: readonly ShellWord[], command: string | undefined): void {
  const executable = values[0] ?? "";
  const bare = basename(executable);
  candidates.push(joinTokensAsRuleCommand(values));
  if (bare !== executable) candidates.push(joinTokensAsRuleCommand([bare, ...values.slice(1)]));
  for (const args of ruleSpellings(bare, values.slice(1))) candidates.push(joinTokensAsRuleCommand([bare, ...args]));
  const firstWord = words[0];
  if (command === undefined || !firstWord) return;
  const spelling = sourceSpelling(command, words);
  candidates.push(spelling);
  if (bare !== executable) candidates.push(`${quoteCommandToken(bare)}${spelling.slice(firstWord.end - firstWord.start)}`);
}

function renderedInvocation(unit: ProjectedSegment, sourceKind: CommandSegmentSourceKind): string {
  const arithmeticIndex = unit.tokens.findIndex((token) => token.arithmeticCarrier);
  const tokens = unit.tokens.slice(Math.max(0, arithmeticIndex));
  const displayed = sourceKind === "find-exec" ? tokens.filter(({ value }) => value !== "{}" && value !== "{}+") : tokens;
  return displayed.map((token) => token.role === "redirect" || token.syntax ? token.value : joinTokensAsRuleCommand([token.value])).join(" ");
}

function segmentGrantCandidates(command: string, unit: ProjectedSegment): readonly string[] {
  if (unit.expandedFunction) return [];
  const candidates = [unit.originalText];
  if (unit.hasDocument) return candidates;
  const words = unit.invocation.words;
  for (const index of unit.prefixPositions.slice(0, 2)) {
    const executable = words[index];
    if (!executable) continue;
    addGrantSpelling(candidates, command, unit, executable);
  }
  return uniqueStrings(candidates);
}

function wildcardOnlyCandidate(command: string, unit: ProjectedSegment, normalizedText: string): string | undefined {
  if (unit.expandedFunction || unit.tokens.some((token) => token.arithmeticCarrier)) return unit.hasDocument ? undefined : normalizedText;
  const literalSpelling = literalWildcardSpelling(command, unit);
  if (literalSpelling || unit.hasDocument || unit.invocation.redirects.length) return literalSpelling;
  const [effective] = unit.effectiveWords;
  if (!effective?.dynamic) return undefined;
  const { words } = unit.invocation;
  const submitted = words[skipLeadingEnvAssignments(wordValues(words), 0)];
  if (effective.start !== submitted?.start) return undefined;
  if (effective.value === submitted.value) return undefined;
  const spelling = command.slice(submitted.start, submitted.end);
  if (spelling !== `"${submitted.value}"`) return undefined;
  return effective.value + command.slice(submitted.end, unit.tokens.at(-1)?.end);
}

function literalWildcardSpelling(command: string, unit: ProjectedSegment): string | undefined {
  const [executable] = unit.effectiveWords;
  if (!executable || (executable.dynamic && !isLiteralHomeExecutable(command, executable))) return undefined;
  const index = unit.tokens.indexOf(executable);
  if (index < 0) return undefined;
  const leading = leadingRedirectSpelling(command, unit, index, executable.start);
  if (leading === undefined) return undefined;
  const tokens = unit.tokens.slice(index);
  const original = sourceSpelling(command, tokens);
  const spaced = sourceSpelling(command, tokens, true);
  const submitted = command.slice(executable.start, executable.end);
  const name = quoteCommandToken(basename(executable.value));
  const spelling = name + leading + spaced.slice(submitted.length);
  if (spelling === original) return undefined;
  const headerEnd = tokens.at(-1)?.end ?? executable.end;
  return spelling + (unit.hasDocument ? unit.originalText.slice(headerEnd - unit.originalStart) : "");
}

function leadingRedirectSpelling(command: string, unit: ProjectedSegment, index: number, start: number): string | undefined {
  const prefix = unit.tokens.slice(0, index);
  if (!prefix.some(({ role }) => role === "redirect")) return "";
  if (!unit.directExecutable || unit.hasDocument || prefix[0]?.role !== "redirect") return undefined;
  const redirects = unit.invocation.redirects.filter(({ target }) => target.end <= start);
  if (!redirects.every(staticFileRedirect)) return undefined;
  return ` ${sourceSpelling(command, prefix, true)}`;
}

const BENIGN_DOCUMENT_ASSIGNMENTS: ReadonlySet<string> = new Set(["A", "B", "C", "D", "FOO", "BAR", "LABEL"]);

function documentStartupReview(command: string, unit: ProjectedSegment): string | undefined {
  const executable = unit.effectiveWords[0];
  if (!executable) return undefined;
  const words = unit.invocation.words;
  const executableIndex = words.findIndex(({ start }) => start === executable.start);
  const prefix = words.slice(leadingControlCount(words), executableIndex);
  for (const word of prefix) {
    const spelling = command.slice(word.start, word.end);
    if ((word.value === "env" && spelling === "env") || spelling === PROJECT_BIN_PATH_ASSIGNMENT) continue;
    const name = word.value.slice(0, word.value.indexOf("="));
    if (word.dynamic || !isEnvAssignment(word.value) || !spelling.startsWith(`${name}=`)) {
      return "The interpreter startup prefix cannot be verified from the inspected document.";
    }
    if (!BENIGN_DOCUMENT_ASSIGNMENTS.has(name)) {
      return `Setting ${name} can change interpreter startup, which the document inspection does not cover.`;
    }
  }
  return undefined;
}

function inspectedDocumentSpelling(unit: ProjectedSegment): string | undefined {
  if (unit.expandedFunction || unit.programSource.kind !== "stdin") return undefined;
  const words = unit.invocation.words;
  const executable = unit.effectiveWords[0];
  if (!executable || executable.dynamic || !unit.prefixPositions.slice(0, 2).some((index) => words[index] === executable)) return undefined;
  const index = unit.tokens.indexOf(executable);
  if (index <= 0 || unit.tokens.slice(0, index).some(({ role }) => role === "redirect")) return undefined;
  return unit.originalText.slice(executable.start - unit.originalStart);
}

function isLiteralHomePath(value: string): boolean {
  return value === "~" || (value.startsWith("~/") && !/[$\x60*?[\]{}]/u.test(value));
}

function isLiteralHomeExecutable(command: string, executable: ShellWord): boolean {
  if (!command.startsWith("~/", executable.start)) return false;
  if (isLiteralHomePath(executable.value)) return true;
  const path = lexShellCommand(command.slice(executable.start + 1, executable.end), {});
  return !("error" in path) && path.tokens.length === 1 && path.tokens[0]?.dynamic === false;
}

function addGrantSpelling(candidates: string[], command: string, unit: ProjectedSegment, executable: ShellWord): void {
  const index = unit.tokens.indexOf(executable);
  if (index < 0) return;
  if (index > 0 && unit.tokens.slice(0, index).some(({ role }) => role === "redirect")) {
    const output = outputGrantSpelling(command, unit);
    if (output) candidates.push(output);
    return;
  }
  const tokens = unit.tokens.slice(index);
  const projected = { ...unit, tokens };
  const exact = sourceSpelling(command, tokens);
  const output = outputGrantSpelling(command, projected);
  candidates.push(exact);
  if (output) candidates.push(output);
  const bare = basename(executable.value);
  if (executable.dynamic || bare === executable.value || command.slice(executable.start, executable.end) !== executable.value) return;
  candidates.push(bare + exact.slice(executable.value.length));
  if (output) candidates.push(bare + output.slice(executable.value.length));
}

function outputGrantSpelling(command: string, unit: ProjectedSegment): string | undefined {
  if (unit.expandedFunction || unit.hasDocument || unit.argv.length === 0 || !unit.invocation.redirects.length) return undefined;
  if (unit.invocation.redirects.some((redirect) => mayObserveOtherRedirects(redirect.operator, redirect.target))) return undefined;
  const kept: ShellLexeme[] = [];
  for (let index = 0; index < unit.tokens.length; index += 1) {
    const token = unit.tokens[index];
    const target = unit.tokens[index + 1];
    if (!token) continue;
    if (token.role === "redirect" && target && eligibleOutputRedirect(token.value, target)) {
      index += 1;
      continue;
    }
    kept.push(token);
  }
  return kept.length === unit.tokens.length ? undefined : sourceSpelling(command, kept);
}

function mayObserveOtherRedirects(operator: string, target: ShellWord): boolean {
  const effect = redirectEffect({ operator, target });
  return "error" in effect || effect.kind === "document" || effect.kind === "here-string" || effect.kind === "unknown" || (effect.kind !== "file" && !operator.includes(">"));
}

function eligibleOutputRedirect(operator: string, target: ShellWord): boolean {
  const effect = redirectEffect({ operator, target });
  if ("error" in effect || effect.fd === 0) return false;
  if (effect.kind === "file") return effect.write && !effect.read;
  return operator.includes(">") && (effect.kind === "close" || effect.kind === "copy" || (effect.kind === "move" && effect.from !== 0));
}

function sourceSpelling(command: string, tokens: readonly ShellWord[], spaceRedirects = false): string {
  let spelling = "";
  let previous: ShellWord | undefined;
  for (const token of tokens) {
    if (previous) {
      const gap = command.slice(previous.end, token.start);
      const compactRedirect = spaceRedirects && gap === "" && (previous.role === "redirect" || token.role === "redirect");
      spelling += !compactRedirect && /^\s*$/u.test(gap) ? gap : " ";
    }
    spelling += command.slice(token.start, token.end);
    previous = token;
  }
  return spelling.trim();
}

export function commandSeparatorSpelling(command: string): string {
  if (!/ {2}|\t/u.test(command)) return command.trim();
  const inputs: HeredocInput[] = [];
  const prepared = prepareShellHeredocs(command, (doc) => inputs.push(doc));
  if (prepared.error) return command.trim();
  const lexed = lexShellCommand(command, { bodies: prepared.bodies, inputs });
  if ("error" in lexed) return command.trim();
  let spelling = "";
  let end = 0;
  for (const token of lexed.tokens) {
    const gap = command.slice(end, token.start);
    spelling += (/^[ \t]+$/u.test(gap) ? " " : gap) + command.slice(token.start, token.end);
    end = token.end;
  }
  return (spelling + command.slice(end)).trim();
}

function normalizeCommandText(command: string): string {
  return command.trim();
}

function joinTokensAsRuleCommand(tokens: readonly string[]): string | undefined {
  return tokens.length > 0
    ? tokens.map((token) => tokenNeedsShellQuoting(token) ? JSON.stringify(token) : token).join(" ")
    : undefined;
}

export function quoteCommandToken(token: string): string {
  if (!tokenNeedsShellQuoting(token)) return token;
  const escaped = token.replace(/[\\"]/gu, String.raw`\$&`);
  return `"${escaped}"`;
}

function tokenNeedsShellQuoting(token: string): boolean {
  if (token === "") return true;
  for (const character of token) {
    if (isShellWhitespace(character) || SHELL_QUOTED_TOKEN_CHARS.has(character)) {
      return true;
    }
  }
  return false;
}

const SHELL_QUOTED_TOKEN_CHARS = new Set([";", "&", "|", "<", ">", "$", "(", ")", "`", "'", '"', "\\"]);

function withPriority(classified: CommandClassification): SegmentClassification {
  return { ...classified, priority: classificationPriority(classified) };
}

function classificationPriority(classified: CommandClassification): number {
  if (classified.hardDenied) {
    return 4;
  }
  if (classified.risk === "dangerous") {
    return 3;
  }
  if (classified.risk === "medium") {
    return 2;
  }
  return classified.primaryAction === "shell" ? 0 : 1;
}

function rebaseNestedClassification(
  rawCommand: string,
  subcommand: ShellSubcommand,
  classified: CommandClassification,
): CommandClassification {
  return {
    ...classified,
    rawCommand,
    normalizedCommand: normalizeCommandText(rawCommand),
    reason: `Nested ${subcommand.syntax}: ${classified.reason}`,
  };
}

function aggregateCommandClassification(
  rawCommand: string,
  selected: SegmentClassification,
  classifications: readonly SegmentClassification[],
): CommandClassification {
  const { priority: _priority, review: _review, uncheckedRuntimeOperands: _operands, ...base } = selected;
  const pathAccesses = aggregatePathAccesses(classifications);
  const targetPaths = uniqueStrings(classifications.flatMap((item) => item.targetPaths));
  const actions = uniquePolicyActions([base.primaryAction, ...classifications.flatMap((item) => item.actions)]);
  const matchedPatterns = uniqueStrings([...base.matchedPatterns, ...classifications.flatMap((item) => item.matchedPatterns)]);
  const error = classifications.find((item) => item.inspectionError === "limit") ?? classifications.find((item) => item.inspectionError);
  const hardDenied = classifications.some((item) => item.hardDenied);
  const review = hardDenied ? undefined : (classifications.find((item) => item.review?.needsPerson) ?? classifications.find((item) => item.review?.checksVisibleCode) ?? classifications.find((item) => item.review))?.review;
  const indirectFileReview = classifications.find((item) => item.indirectFileReview)?.indirectFileReview;
  const unresolvedChildren = classifications.flatMap((item) => item.unresolvedChildren ?? []);
  return {
    ...base,
    ...(indirectFileReview ? { indirectFileReview } : {}),
    ...(review ? { review } : {}),
    ...(error?.inspectionError ? { inspectionError: error.inspectionError } : {}),
    ...(unresolvedChildren.length ? { unresolvedChildren } : {}),
    ...(classifications.some(({ uncheckedRuntimeOperands }) => uncheckedRuntimeOperands === true) ? { uncheckedRuntimeOperands: true as const } : {}),
    ...(classifications.some((item) => item.listsEnvironment) ? { listsEnvironment: true as const } : {}),
    ...(hardDenied ? { hardDenied, kind: "hard-denied", risk: "hard-denied", requiresUserDecision: false } : {}),
    reason: error?.inspectionError === "limit" ? error.reason : base.reason,
    dangerous: hardDenied || classifications.some((item) => item.dangerous),
    rawCommand,
    normalizedCommand: normalizeCommandText(rawCommand),
    actions,
    matchedPatterns,
    targetPaths,
    pathAccesses,
    credentialAccess: classifications.some((item) => item.credentialAccess),
  };
}

function aggregatePathAccesses(classifications: readonly SegmentClassification[]): readonly CommandPathAccess[] {
  return classifications.flatMap(({ pathAccesses }) => pathAccesses);
}

function splitCommandSegments(tokens: readonly ShellLexeme[]): readonly LexicalSegment[] {
  const segments: LexicalSegment[] = [];
  let current: ShellLexeme[] = [];
  let piped = false;
  let chained: true | undefined = true;
  let inOrder: true | undefined = true;
  let afterAnd: true | undefined;
  for (const token of tokens) {
    if (interruptedShellOrder(token, /^(?:until|while)$/u)) chained = undefined;
    if (interruptedShellOrder(token, /^(?:for|select|until|while)$/u)) inOrder = undefined;
    const isBody = token.syntax === true && startsBody(current, token.value);
    if (!isSegmentBoundary(token, current, isBody)) {
      current.push(token);
      continue;
    }
    if (current.length) {
      segments.push({ tokens: current, piped, chained, inOrder, afterAnd });
      current = [];
      piped = false;
    }
    piped = pipelineFlagAfterBoundary(token.value, piped);
    if (!isChainedBoundary(token.value, isBody)) chained = undefined;
    afterAnd = isAndBoundary(token.value, isBody);
  }
  if (current.length) segments.push({ tokens: current, piped, chained, inOrder, afterAnd });
  return segments;
}

function isChainedBoundary(value: string, isBody: boolean): boolean {
  return !isBody && ["&&", "(", "{", "|", "|&"].includes(value);
}

function isAndBoundary(value: string, isBody: boolean): true | undefined {
  return !isBody && value === "&&" ? true : undefined;
}

function isSegmentBoundary(token: ShellLexeme, current: readonly ShellLexeme[], isBody: boolean): boolean {
  return isBody || (token.syntax === true && isShellSegmentBoundaryToken(token.value, current.length === 0));
}

function pipelineFlagAfterBoundary(token: string, piped: boolean): boolean {
  return SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(token) ? token === "|" || token === "|&" : piped;
}

function interruptedShellOrder(token: ShellLexeme, loopHeaders: RegExp): boolean {
  return token.startsFunction === true || (token.syntax === true && loopHeaders.test(token.value));
}

function startsBody(header: readonly ShellLexeme[], token: string): boolean {
  const words = header.filter(({ value }) => value !== "time" && value !== "-p" && value !== "--");
  const controls = leadingControlCount(words);
  const isTest = words[controls]?.value === "[[" && words.at(-1)?.value === "]]";
  if (isTest || header.at(-2)?.arithmeticCarrier) return SHELL_COMMAND_POSITION_BOUNDARY_TOKENS.has(token);
  return token === "do" && controls === words.length && /^(?:for|select)$/u.test(words.at(-2)?.value ?? "");
}

function unwrapExecutable(words: readonly ShellWord[], leading: number): UnwrappedExecutable {
  const values = wordValues(words);
  const prefixPositions: number[] = [];
  let index = skipLeadingEnvAssignments(values, leading);
  let uncertainPrefix = false;
  while (index < words.length) {
    prefixPositions.push(index);
    const step = indexAfterPrefix(words, values, index, uncertainPrefix);
    if (step.nextIndex === undefined) return { ...step, prefixPositions };
    uncertainPrefix ||= words.slice(index, step.nextIndex).some(({ dynamic }) => dynamic);
    index = step.nextIndex;
  }
  return { prefixPositions };
}

type PrefixStep = Omit<UnwrappedExecutable, "prefixPositions"> & { readonly nextIndex?: number };

function indexAfterPrefix(words: readonly ShellWord[], values: readonly string[], index: number, uncertainPrefix: boolean): PrefixStep {
  const name = basename(values[index] ?? "").toLowerCase();
  if (values[index] === "exec") return afterExecPrefix(words, values, index, uncertainPrefix);
  if (name === "env") {
    const env = unwrapEnv(values, index + 1);
    if (env.split) {
      const operand = words[env.split.wordIndex];
      if (!operand) return { index, selectionError: "env has no program string for its split option." };
      return { index, innerCommand: { program: operand.value.slice(env.split.offset), following: words.slice(env.index), dynamic: operand.dynamic } };
    }
    if (env.index < words.length) return { nextIndex: env.index };
    return { index };
  }
  return isPrefixWrapper(values, index) ? { nextIndex: skipPrefixWrapper(name, values, index + 1) } : { index };
}

function afterExecPrefix(words: readonly ShellWord[], values: readonly string[], index: number, uncertainPrefix: boolean): PrefixStep {
  const start = index + 1;
  const program = execProgramIndex(values.slice(start));
  const likely = words.findIndex(({ value, dynamic }, at) => at >= start && !dynamic && !value.startsWith("-") && values[at - 1] !== "-a");
  const failure = { selectionError: "GuardMe could not safely select the program after exec options.", ...(likely < 0 ? {} : { index: likely }) };
  if (program === "unknown" || uncertainPrefix || words[index]?.dynamic) return failure;
  const nextIndex = program === undefined ? undefined : start + program;
  if (words.slice(start, nextIndex).some(({ dynamic }) => dynamic)) return failure;
  const selected = nextIndex === undefined ? undefined : words[nextIndex];
  if (selected?.dynamic && !isLiteralHomePath(selected.value)) return failure;
  return { nextIndex };
}

function skipLeadingEnvAssignments(tokens: readonly string[], startIndex: number): number {
  let index = startIndex;
  while (index < tokens.length && isEnvAssignment(tokens[index] ?? "")) {
    index += 1;
  }
  return index;
}

export function localScriptExecutionFromSegment({ argv, programSource: source, segmentId }: Pick<ExecutableCommandSegment, "argv" | "programSource" | "segmentId">): LocalScriptExecution | undefined {
  const [commandToken = "", ...args] = argv;
  const commandName = basename(commandToken).toLowerCase();
  const invocation = joinTokensAsCommand(argv) ?? commandToken;
  if (STDIN_SHELLS.has(commandName)) {
    return source.kind === "file" ? { segmentId, rawPath: source.word.value, invocation, shellHint: true, via: "shell-wrapper" } : undefined;
  }
  if (commandToken === "." || commandName === "source") {
    const scriptPath = args.find((arg) => arg !== "--" && !arg.startsWith("-"));
    return scriptPath ? { segmentId, rawPath: scriptPath, invocation, shellHint: true, via: "shell-wrapper" } : undefined;
  }
  if (isLocalScriptExecutableToken(commandToken) && !isProjectBuildWrapper(commandToken)) {
    return { segmentId, rawPath: commandToken, invocation, shellHint: false, via: "direct" };
  }
  return undefined;
}

const PROJECT_BUILD_WRAPPERS = new Set(["gradlew", "mvnw"]);

function isProjectBuildWrapper(commandToken: string): boolean {
  return PROJECT_BUILD_WRAPPERS.has(basename(commandToken)) && !commandToken.startsWith("/") && !commandToken.split("/").includes("..");
}

const STDIN_SHELLS = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
const PYTHON_NAME = /^python[\d.]*$/u;
const SHELL_OPTIONS_WITH_VALUE = new Set(["-o", "+o", "-O", "+O", "--init-file", "--rcfile"]);
const SHELL_LONG_OPTIONS = new Set(["--login", "--noprofile", "--norc", "--posix", "--restricted", "--verbose"]);
const SHELL_SHORT_OPTIONS = /^[-+][abefhiklmnprstuvxBCHP]+$/u;

interface RunnerOptions {
  readonly inline: readonly string[];
  readonly values: ReadonlySet<string>;
  readonly switches: ReadonlySet<string>;
  readonly attachedValues?: ReadonlySet<string>;
  readonly optionalAttachedValues?: ReadonlySet<string>;
  readonly other?: ReadonlySet<string>;
}

const RUNNER_OPTIONS: ReadonlyMap<string, RunnerOptions> = new Map([
  ["python", {
    inline: ["-c"], values: new Set(["-W", "-X", "--check-hash-based-pycs"]), attachedValues: new Set(["-W", "-X"]),
    switches: new Set(["-b", "-bb", "-B", "-d", "-E", "-i", "-I", "-O", "-OO", "-P", "-q", "-s", "-S", "-u", "-v", "-vv", "-x"]), other: new Set(["-m"]),
  }],
  ["node", {
    inline: ["--eval", "--print", "-pe", "-e"],
    values: new Set(["-r", "--require", "--import", "--loader", "--experimental-loader", "--conditions", "-C", "--input-type", "--env-file", "--env-file-if-exists", "--title", "--stack-size", "--max-old-space-size", "--watch-path", "--inspect-port"]),
    attachedValues: new Set(["-r", "-C"]), switches: new Set(["-i", "--interactive", "--trace-warnings", "--no-warnings", "--enable-source-maps", "--experimental-strip-types", "--experimental-transform-types", "--no-experimental-strip-types", "--experimental-vm-modules", "--watch", "--watch-preserve-output"]),
    optionalAttachedValues: new Set(["--inspect", "--inspect-brk", "--inspect-wait"]),
    other: new Set(["--test", "--check", "-c"]),
  }],
  ["perl", { inline: ["-e", "-E"], values: new Set(["-I", "-M", "-m"]), attachedValues: new Set(["-I", "-M", "-m"]), switches: new Set(["-w", "-W", "-T", "-t", "-c", "-n", "-p", "-a", "-l"]) }],
  ["ruby", { inline: ["-e"], values: new Set(["-r", "-I", "-C", "-E", "-F"]), attachedValues: new Set(["-r", "-I", "-C", "-E", "-F"]), switches: new Set(["-v", "-w", "-d", "-n", "-p", "-a", "-l", "--disable-gems", "--enable-frozen-string-literal"]) }],
  ["php", { inline: ["-r"], values: new Set(["-c", "-d", "-z"]), attachedValues: new Set(["-d"]), switches: new Set(["-n", "-q", "-l"]) }],
]);

export type ProgramSource =
  | { readonly kind: "none" | "unrecognized" }
  | { readonly kind: "other"; readonly option: string }
  | { readonly kind: "file" | "shell"; readonly word: ShellWord }
  | { readonly kind: "inline"; readonly words: readonly ShellWord[] }
  | { readonly kind: "package-script"; readonly name: string }
  | { readonly kind: "stdin"; readonly shell: boolean }
  | { readonly kind: "error" | "review"; readonly reason: string };

type SelectedInspection =
  | { readonly kind: "none" }
  | { readonly kind: "error" | "review"; readonly reason: string }
  | {
    readonly kind: "shell" | "inline" | "stdin";
    readonly parts: readonly { readonly text: string; readonly dynamic: boolean }[];
    readonly shell: boolean;
    readonly reviewReason?: string;
  };

function codeRunnerKind(name: string): string {
  if (STDIN_SHELLS.has(name)) return "shell";
  if (PYTHON_NAME.test(name)) return "python";
  return name === "nodejs" ? "node" : name;
}

function selectProgram(words: readonly ShellWord[]): ProgramSource {
  const executable = words[0];
  if (!executable) return { kind: "none" };
  const reader = basename(executable.value).toLowerCase();
  const kind = codeRunnerKind(reader);
  if (kind === "shell") return selectShellProgram(reader, words.slice(1));
  const options = RUNNER_OPTIONS.get(kind);
  return options ? selectInterpreterProgram(kind, words.slice(1), options) : { kind: "unrecognized" };
}

interface RunnerInterpreterInvocation {
  readonly words: readonly ShellWord[];
  readonly source: ProgramSource;
}

const SCRIPT_RUNNER_PREFIXES = [["uv", "run"], ["poetry", "run"], ["pipenv", "run"], ["pnpm", "exec"], ["npx"], ["pdm", "run"], ["hatch", "run"]] as const;
const RUNNER_VALUE_OPTIONS = new Set(["--with", "--python", "--project", "--directory", "--package", "-p", "--env-file", "--group", "--extra"]);

function selectRunnerInterpreter(tokens: readonly ShellWord[]): RunnerInterpreterInvocation | undefined {
  const prefix = SCRIPT_RUNNER_PREFIXES.find((candidate) => candidate.every((word, index) => tokens[index]?.value === word));
  if (!prefix) return undefined;
  let index = prefix.length;
  while (index < tokens.length && tokens[index]?.value.startsWith("-")) {
    index += RUNNER_VALUE_OPTIONS.has(tokens[index]?.value ?? "") ? 2 : 1;
  }
  const words = tokens.slice(index);
  const kind = codeRunnerKind(basename(words[0]?.value ?? "").toLowerCase());
  const options = RUNNER_OPTIONS.get(kind);
  return { words, source: options ? selectInterpreterProgram(kind, words.slice(1), options) : { kind: "unrecognized" } };
}

interface ShellReaderMode {
  readonly reader: string;
  stdin: boolean;
  syntaxOnly: boolean;
  interactiveOrPlus: boolean;
}

type ProgramOption = { readonly nextIndex: number } | { readonly source: ProgramSource };

function selectShellProgram(reader: string, args: readonly ShellWord[]): ProgramSource {
  const mode: ShellReaderMode = { reader, stdin: false, syntaxOnly: false, interactiveOrPlus: false };
  let index = 0;
  for (;;) {
    const option = shellProgramOption(args, index, mode);
    if ("source" in option) return option.source;
    index = option.nextIndex;
  }
}

const SHELL_COMMAND_STRING_OPTION = /^-[abefhiklmnprstuvxBCHP]*c[abefhiklmnprstuvxBCHP]*$/u;

function shellProgramOption(args: readonly ShellWord[], index: number, mode: ShellReaderMode): ProgramOption {
  const word = args[index];
  const arg = word?.value;
  const noExec = mode.syntaxOnly && !mode.interactiveOrPlus;
  if (!word) return { source: shellPositional(undefined, mode.stdin, noExec) };
  if (word.dynamic) return { source: uncertainProgram() };
  if (arg === "--" || (arg === "-" && mode.reader === "bash")) {
    const positional = args[index + 1];
    if (positional && !mode.stdin && !noExec && positional.value !== "-") return { source: requiredProgramWord("file", positional) };
    return { source: shellPositional(undefined, mode.stdin, noExec) };
  }
  if (printsAndExits("shell", word.value)) return { source: { kind: "none" } };
  if (SHELL_COMMAND_STRING_OPTION.test(word.value)) return { source: shellInlineProgram(mode, word.value, args[index + 1]) };
  if (SHELL_OPTIONS_WITH_VALUE.has(word.value)) {
    if (!args[index + 1] || args[index + 1]?.dynamic) return { source: uncertainProgram() };
    mode.interactiveOrPlus ||= word.value.startsWith("+");
    return { nextIndex: index + 2 };
  }
  if (SHELL_LONG_OPTIONS.has(word.value)) return { nextIndex: index + 1 };
  if (SHELL_SHORT_OPTIONS.test(word.value)) {
    updateShellReaderMode(mode, word.value);
    return { nextIndex: index + 1 };
  }
  return { source: shellPositional(word, mode.stdin, noExec) };
}

function shellInlineProgram(mode: ShellReaderMode, flags: string, operand: ShellWord | undefined): ProgramSource {
  updateShellReaderMode(mode, flags);
  const source = requiredProgramWord("shell", operand);
  if (source.kind !== "error" && mode.syntaxOnly && !mode.interactiveOrPlus) return { kind: "none" };
  return source;
}

function updateShellReaderMode(mode: ShellReaderMode, flags: string): void {
  const plus = flags.startsWith("+");
  mode.stdin ||= !plus && flags.includes("s");
  mode.syntaxOnly ||= !plus && flags.includes("n");
  mode.interactiveOrPlus ||= plus || flags.includes("i");
}

function shellPositional(word: ShellWord | undefined, stdin: boolean, noExec: boolean): ProgramSource {
  if (word && word.value !== "-" && (word.dynamic || word.value.startsWith("-") || word.value.startsWith("+"))) return uncertainProgram();
  if (noExec) return { kind: "none" };
  if (stdin || !word || word.value === "-") return { kind: "stdin", shell: true };
  return { kind: "file", word };
}

function selectInterpreterProgram(kind: string, args: readonly ShellWord[], options: RunnerOptions): ProgramSource {
  if (kind === "node") return selectNodeProgram(args, options);
  let index = 0;
  for (;;) {
    const result = interpreterProgramOption(kind, args, index, options);
    if ("source" in result) return result.source;
    index = result.nextIndex;
  }
}

interface NodeProgramSelection {
  readonly evalWords: ShellWord[];
  mode?: ProgramSource;
  packageScript?: ProgramSource & { kind: "package-script" };
}

function selectNodeProgram(args: readonly ShellWord[], options: RunnerOptions): ProgramSource {
  const selection: NodeProgramSelection = { evalWords: [] };
  let index = 0;
  for (;;) {
    const word = args[index];
    const arg = word?.value;
    if (!word || arg === "--" || arg === "-" || !arg?.startsWith("-")) {
      if (word?.dynamic && !isNodeTestPattern(word, selection)) return uncertainProgram();
      const positional = arg === "--" ? args[index + 1] : word;
      return finishNodeProgram(selection, positional);
    }
    const result = selectNodeOption(args, index, word, options, selection);
    if ("source" in result) return result.source;
    index = result.nextIndex;
  }
}

function isNodeTestPattern(word: ShellWord, selection: NodeProgramSelection): boolean {
  return selection.mode?.kind === "other" && selection.mode.option === "--test" && !selection.packageScript &&
    selection.evalWords.length === 0 && /[*?[]/u.test(word.value) && !/[$`]/u.test(word.value) && !word.processSubstitution;
}

function finishNodeProgram(selection: NodeProgramSelection, positional: ShellWord | undefined): ProgramSource {
  if (selection.evalWords.length > 0) {
    return selection.packageScript ? uncertainProgram() : { kind: "inline", words: selection.evalWords };
  }
  if (selection.mode?.kind === "none" && positional?.value === "-") return { kind: "stdin", shell: false };
  return selection.packageScript ?? selection.mode ?? interpreterPositional(positional);
}

function selectNodeOption(args: readonly ShellWord[], index: number, word: ShellWord, options: RunnerOptions, selection: NodeProgramSelection): ProgramOption {
  const arg = word.value;
  const inline = inlineOptionOperand(options.inline, args, index, word) ?? nodePrintOperand(args, index, arg);
  if (inline) {
    if (inline.nextIndex === index + 1 && !inline.word && !word.dynamic) return { nextIndex: index + 1 };
    const source = requiredProgramWord("inline", inline.word);
    if (source.kind !== "inline") return { source };
    selection.evalWords.push(...source.words);
    return { nextIndex: inline.nextIndex };
  }
  if (!word.dynamic && (printsAndExits("node", arg) || arg === "-h")) {
    selection.mode = { kind: "none" };
    return { nextIndex: index + 1 };
  }
  if (!word.dynamic && options.other?.has(arg)) {
    selection.mode = { kind: "other", option: arg };
    return { nextIndex: index + 1 };
  }
  if (arg === "--run" || arg.startsWith("--run=")) return selectNodePackageScript(args, index, word, selection);
  return optionArityResult(options, args, index, word);
}

function nodePrintOperand(args: readonly ShellWord[], index: number, arg: string): InlineOperand | undefined {
  if (arg !== "-p" && arg !== "--print") return undefined;
  const next = args[index + 1];
  if (!next || next.value.startsWith("-")) return { word: undefined, nextIndex: index + 1 };
  return { word: next.dynamic ? { ...next, singleWord: undefined } : next, nextIndex: index + 2 };
}

function selectNodePackageScript(args: readonly ShellWord[], index: number, word: ShellWord, selection: NodeProgramSelection): ProgramOption {
  const separated = word.value === "--run";
  const name = separated ? args[index + 1] : { ...word, value: word.value.slice("--run=".length) };
  if (!name?.value || name.dynamic || selection.packageScript) return { source: uncertainProgram() };
  selection.packageScript = { kind: "package-script", name: name.value };
  return { nextIndex: index + (separated ? 2 : 1) };
}

function interpreterProgramOption(kind: string, args: readonly ShellWord[], index: number, options: RunnerOptions): ProgramOption {
  const word = args[index];
  if (!word) return { source: { kind: "stdin", shell: false } };
  const arg = word.value;
  if (arg === "--") return { source: interpreterPositional(args[index + 1]) };
  const inline = inlineOptionOperand(options.inline, args, index, word);
  if (inline) return { source: requiredProgramWord("inline", inline.word) };
  const rubyVersionOnly = kind === "ruby" && arg === "-v" && index === args.length - 1;
  if (!word.dynamic && (rubyVersionOnly || printsAndExits(kind, arg))) return { source: { kind: "none" } };
  if (options.other?.has(arg)) return { source: namedProgramOption(arg, args[index + 1]) };
  if (kind === "php" && arg === "-f") return { source: requiredProgramWord("file", args[index + 1]) };
  return optionArityResult(options, args, index, word);
}

function namedProgramOption(option: string, operand: ShellWord | undefined): ProgramSource {
  if (option === "-m" && (!operand || operand.dynamic)) return uncertainProgram();
  return { kind: "other", option };
}

function optionArityResult(options: RunnerOptions, args: readonly ShellWord[], index: number, word: ShellWord): ProgramOption {
  const arg = word.value;
  const arity = runnerOptionArity(arg, options);
  if (arity === 1) {
    const value: ProgramWord | undefined = args[index + 1];
    const knownWidth = value && (!value.dynamic || (arg === "--title" && value.singleWord));
    return knownWidth ? { nextIndex: index + 2 } : { source: uncertainProgram() };
  }
  if (arity === 0) return word.dynamic && !arg.includes("=") ? { source: uncertainProgram() } : { nextIndex: index + 1 };
  if (arg === "-" || !arg.startsWith("-")) return { source: interpreterPositional(word) };
  if (word.dynamic) return { source: uncertainProgram() };
  if (/^--[a-z0-9][\w-]*(?:=.*)?$/isu.test(arg)) return { nextIndex: index + 1 };
  return { source: reviewProgram("GuardMe could not select a program operand after an unrecognized interpreter option.") };
}

interface InlineOperand {
  readonly word: ProgramWord | undefined;
  readonly nextIndex: number;
}

function inlineOptionOperand(flags: readonly string[], args: readonly ShellWord[], index: number, word: ShellWord): InlineOperand | undefined {
  const argument = word.value;
  for (const flag of flags) {
    if (argument === flag && flag !== "--print") return { word: args[index + 1], nextIndex: index + 2 };
    const prefix = flag.startsWith("--") ? `${flag}=` : flag;
    if (argument.startsWith(prefix) && argument.length > flag.length) {
      return { word: { ...word, value: argument.slice(prefix.length) }, nextIndex: index + 1 };
    }
  }
  return undefined;
}

function runnerOptionArity(arg: string, options: RunnerOptions): 0 | 1 | undefined {
  if (options.values.has(arg)) return 1;
  if (options.switches.has(arg) || options.optionalAttachedValues?.has(arg)) return 0;
  if (arg.startsWith("--") && arg.includes("=")) {
    const name = arg.slice(0, arg.indexOf("="));
    if (options.values.has(name) || options.optionalAttachedValues?.has(name)) return 0;
  }
  if (options.attachedValues && [...options.attachedValues].some((option) => arg.startsWith(option) && arg.length > option.length)) return 0;
  return undefined;
}

function printsAndExits(kind: string, arg: string): boolean {
  return arg === "--version" || arg === "--help" || ((kind === "node" || kind === "php") && arg === "-v") || (kind === "python" && (arg === "-V" || arg === "-h"));
}

function interpreterPositional(word: ShellWord | undefined): ProgramSource {
  if (!word || word.value === "-") return { kind: "stdin", shell: false };
  if (word.dynamic) return uncertainProgram();
  return { kind: "file", word };
}

function requiredProgramWord(kind: "shell" | "inline" | "file", word: ProgramWord | undefined): ProgramSource {
  if (!word) return { kind: "error", reason: "Required shell or interpreter program operand is missing." };
  if (word.dynamic && (kind === "file" || !word.singleWord)) return uncertainProgram();
  return kind === "inline" ? { kind, words: [word] } : { kind, word };
}

function uncertainProgram(): ProgramSource & { kind: "error" } {
  return { kind: "error", reason: "Shell or interpreter program operand could not be selected safely." };
}

function selectInspection(unit: ProjectedSegment, documents: readonly HeredocInput[]): SelectedInspection {
  if (unit.uncertainExecutable) return { kind: "error", reason: DYNAMIC_EXECUTABLE_REASON };
  if (unit.selectionError) return { kind: "error", reason: unit.selectionError };
  const source = unit.programSource;
  if (source.kind === "error" || source.kind === "review") return source;
  const runnerSource = unit.runnerInterpreter?.source;
  if (runnerSource?.kind === "error" || runnerSource?.kind === "review") return runnerSource;
  if (source.kind === "stdin") return inspectStdin(unit, source.shell, documents);
  if (source.kind === "shell") return inspectProgramWords("shell", [source.word], true);
  if (source.kind === "inline") return inspectProgramWords("inline", source.words, false);
  if (runnerSource?.kind === "inline") return inspectProgramWords("inline", runnerSource.words, false);
  return { kind: "none" };
}

function inspectProgramWords(kind: "shell" | "inline" | "stdin", words: readonly ShellWord[], shell: boolean): SelectedInspection {
  const parts = words.map(({ value, dynamic }) => ({ text: value, dynamic }));
  const reviewReason = parts.some(({ dynamic }) => dynamic) ? "The program operand may expand to bytes GuardMe cannot inspect." : undefined;
  return { kind, parts, shell, ...(reviewReason ? { reviewReason } : {}) };
}

function inspectStdin(unit: ProjectedSegment, shell: boolean, documents: readonly HeredocInput[]): SelectedInspection {
  const binding = stdinBinding(unit.stdinRedirects ?? unit.invocation.redirects);
  if (binding.kind === "unknown") return { kind: "error", reason: "Executable stdin is closed, unreadable or has unresolved descriptor routing." };
  if (binding.kind === "here-string") {
    const target = binding.redirect.target;
    return inspectProgramWords("stdin", [{ ...target, value: `${target.value}\n` }], shell);
  }
  if (binding.kind === "document") {
    const doc = documents.find(({ markerStart }) => markerStart === binding.redirect.target.start);
    return doc ? { kind: "stdin", parts: [{ text: doc.text, dynamic: false }], shell } : { kind: "error", reason: "Executable heredoc has no inspected source span." };
  }
  return reviewProgram(unit.piped && binding.kind === "none" ? "Executable stdin comes from an uninspected pipeline." : "Executable stdin does not have exact inspectable bytes.");
}

function reviewProgram(reason: string): { readonly kind: "review"; readonly reason: string } {
  return { kind: "review", reason };
}

function isLocalScriptExecutableToken(token: string): boolean {
  if (token === "") {
    return false;
  }
  if (token.startsWith("./") || token.startsWith("../")) {
    return true;
  }
  return LOCAL_SCRIPT_EXTENSIONS.has(scriptExtension(token));
}

function scriptExtension(token: string): string {
  const dotIndex = token.lastIndexOf(".");
  return dotIndex < 0 ? "" : token.slice(dotIndex).toLowerCase();
}

function packageScriptExecutionFromSegment(segment: ExecutableCommandSegment): PackageScriptExecution | undefined {
  const { argv: tokens, programSource, segmentId } = segment;
  if (programSource.kind === "package-script") {
    const changesDirectory = prefixChangesDirectory(segment);
    return {
      segmentId, rawPath: "package.json", invocation: segment.normalizedText, packageManager: "node", scriptName: programSource.name,
      ...(changesDirectory ? { changesDirectory: true } : {}),
    };
  }
  const [executable = "", ...args] = tokens;
  const commandName = basename(executable).toLowerCase();
  if (!isPackageManager(commandName)) return undefined;

  const scriptName = packageScriptName(commandName, args);
  if (!scriptName) {
    return undefined;
  }

  return {
    segmentId, rawPath: packageScriptPackageJsonPath(args),
    invocation: joinTokensAsCommand(tokens) ?? `${commandName} ${scriptName}`,
    packageManager: commandName,
    scriptName,
  };
}

function prefixChangesDirectory({ invocation: { words }, prefixPositions }: ExecutableCommandSegment): boolean {
  return prefixPositions.slice(0, -1).some((position, index) => {
    if (words[position]?.value === "exec") return false;
    return words.slice(position + 1, prefixPositions[index + 1]).some(({ value }) =>
      value === "-C" || value === "--chdir" || value.startsWith("--chdir="));
  });
}

type PackageManager = Exclude<PackageScriptExecution["packageManager"], "node">;

function packageScriptName(commandName: PackageManager, args: readonly string[]): string | undefined {
  const subcommand = packageManagerSubcommand(args);
  if (!subcommand) {
    return undefined;
  }

  if (commandName === "bun") {
    return subcommand.name === "run" ? scriptNameAfterRunSubcommand(args.slice(subcommand.index + 1)) : undefined;
  }

  if (subcommand.name === "run" || subcommand.name === "run-script") {
    return scriptNameAfterRunSubcommand(args.slice(subcommand.index + 1));
  }

  if (commandName === "npm" && subcommand.name === "t") {
    return "test";
  }

  return PACKAGE_SCRIPT_ALIASES.has(subcommand.name) ? subcommand.name : undefined;
}

function packageScriptPackageJsonPath(args: readonly string[]): string {
  const directory = packageManagerDirectoryOption(args);
  return directory ? join(directory, "package.json") : "package.json";
}

function packageManagerDirectoryOption(args: readonly string[]): string | undefined {
  let directory: string | undefined;
  let index = 0;
  while (index < args.length) {
    const step = readPackageManagerDirectoryOption(args, index);
    if (step.directory) {
      directory = step.directory;
    }
    if (step.stop) {
      break;
    }
    index = step.nextIndex;
  }
  return directory;
}

function readPackageManagerDirectoryOption(
  args: readonly string[],
  index: number,
): { readonly nextIndex: number; readonly directory?: string; readonly stop?: boolean } {
  const arg = args[index] ?? "";
  if (arg === "--") {
    return { nextIndex: index + 1, stop: true };
  }
  if (PACKAGE_MANAGER_CWD_OPTIONS_WITH_VALUES.has(arg)) {
    return { nextIndex: index + 2, directory: args[index + 1] };
  }
  const inlineLongOption = PACKAGE_MANAGER_CWD_LONG_OPTIONS_WITH_VALUES.find((option) => arg.startsWith(`${option}=`));
  if (inlineLongOption) {
    return { nextIndex: index + 1, directory: arg.slice(inlineLongOption.length + 1) };
  }
  if (arg.startsWith("-C") && arg.length > 2) {
    return { nextIndex: index + 1, directory: arg.slice(2) };
  }
  return { nextIndex: PACKAGE_MANAGER_OPTIONS_WITH_VALUES.has(arg) ? index + 2 : index + 1 };
}

function scriptNameAfterRunSubcommand(args: readonly string[]): string | undefined {
  const scriptIndex = firstNonOptionIndex(args, PACKAGE_EXEC_OPTIONS_WITH_VALUES);
  const scriptName = scriptIndex === undefined ? undefined : args[scriptIndex];
  return scriptName && !scriptName.startsWith("-") ? scriptName : undefined;
}

function isPackageManager(commandName: string | undefined): commandName is PackageManager {
  return commandName === "npm" || commandName === "pnpm" || commandName === "yarn" || commandName === "bun";
}

function unshareBoundaryClassification(rawCommand: string, commandName: string, args: readonly string[]): UnownedClassification | undefined {
  if (commandName !== "unshare" || !unshareMovesCommand(args)) return undefined;
  return classification({
    rawCommand,
    kind: "dangerous",
    primaryAction: "shell",
    risk: "dangerous",
    reason: "unshare changes the root or working directory of the command it runs, or mounts a namespace onto a file, so its paths cannot be checked.",
    matchedPatterns: ["unshare"],
    targetPaths: [],
    hardDenied: false,
    dangerous: true,
    requiresUserDecision: true,
  });
}

type ForwardedChild = { readonly words: readonly ShellWord[]; readonly runtimeArguments?: RuntimeArguments };
type WrapperChild = ForwardedChild | { readonly program: string };

type WrapperSelection = {
  readonly name: string;
  readonly children: readonly WrapperChild[];
  readonly unresolved: boolean;
};

function selectWrapperChildren(command: string, unit: ProjectedSegment): WrapperSelection {
  const [executable, ...words] = unit.effectiveWords;
  const name = basename(executable?.value ?? "").toLowerCase();
  if (unit.uncertainExecutable) return { name, children: [], unresolved: false };
  const selection = wrapperChildren(command, name, words, wordValues(words));
  const children = selection.children.filter((child) => !("words" in child) || child.words.length > 0);
  return { name, children, unresolved: selection.unresolved || children.length !== selection.children.length };
}

function wrapperChildren(command: string, name: string, words: readonly ShellWord[], args: readonly string[]): Omit<WrapperSelection, "name"> {
  if (name === "find") return findExecChildren(command, words);
  if (name === "xargs" || name === "parallel") return runtimeArgumentChild(command, name, words, args);
  if (name === "eval") return { children: args.length ? [{ program: args.join(" ") }] : [], unresolved: words.some(({ dynamic }) => dynamic) };
  if (name === "script") return scriptChild(words, args);
  if (name === "watch") return watchChild(words, args);
  if (name === "npx" || name === "bunx") return packageRunnerChild(words, args);
  if (isPackageManager(name)) {
    const subcommand = packageManagerSubcommand(args);
    if (subcommand && PACKAGE_MANAGER_SUBCOMMANDS.has(subcommand.name)) {
      return packageRunnerChild(words.slice(subcommand.index + 1), args.slice(subcommand.index + 1));
    }
  }
  return optionWrapperChild(name, words, args);
}

function runtimeArgumentChild(command: string, name: string, words: readonly ShellWord[], args: readonly string[]): Omit<WrapperSelection, "name"> {
  if (args[0] === "--help" || args[0] === "--version") return { children: [], unresolved: false };
  const index = firstNonOptionIndex(args, name === "xargs" ? XARGS_OPTIONS_WITH_VALUES : WRAPPER_OPTIONS_WITH_VALUES);
  if (index === undefined) return { children: [], unresolved: true };
  const options = args.slice(0, index);
  const replacement = name === "xargs" ? xargsReplacement(options) : "{}";
  const consumed = words.slice(0, index);
  const runtimeArguments = name === "xargs" ? xargsRuntimeArguments(options, replacement) : "unresolved";
  const stdin = runtimeArguments !== "unresolved";
  const selected = words.slice(index).map((word) => markRuntimePlaceholder(command, word, replacement, stdin ? "stdin" : undefined));
  const unresolved = consumed.some((word) => word.dynamic && !(stdin && isLiteralRuntimeTemplate(command, word)));
  return { children: [{ words: selected, runtimeArguments }], unresolved };
}

function xargsReplacement(options: readonly string[]): string {
  let replacement = "";
  for (let index = 0; index < options.length; index += 1) {
    const option = options[index] ?? "";
    if (option === "-I") {
      replacement = options[index + 1] ?? "{}";
    } else if (option === "--replace" || option === "-i") {
      replacement = "{}";
    } else if (option.startsWith("--replace=")) {
      replacement = option.slice("--replace=".length);
    } else if (option.startsWith("-I") || option.startsWith("-i")) {
      replacement = option.slice(2);
    }
    if (XARGS_OPTIONS_WITH_VALUES.has(option)) index += 1;
  }
  return replacement;
}

const XARGS_STDIN_FLAGS = new Set(["--null", "--no-run-if-empty", "--verbose", "--interactive", "--exit", "--replace", "--eof", "--show-limits"]);

function xargsRuntimeArguments(options: readonly string[], replacement: string): RuntimeArguments {
  let maxArgs: string | undefined;
  let nonempty = false;
  for (let index = 0; index < options.length; index += 1) {
    const option = options[index] ?? "";
    if (option === "-r" || option === "--no-run-if-empty") nonempty = true;
    if (XARGS_OPTIONS_WITH_VALUES.has(option)) {
      const operand = options[index + 1] ?? "";
      const batchSize = xargsSeparateBatchSize(option, operand, maxArgs);
      if (batchSize === false) return "unresolved";
      maxArgs = batchSize;
      index += 1;
      continue;
    }
    maxArgs = xargsInlineBatchSize(option, maxArgs);
    if (!isKnownXargsFlag(option)) return "unresolved";
  }
  if (replacement) return "replacement";
  return nonempty && maxArgs === "1" ? "append-one" : "append";
}

function xargsSeparateBatchSize(option: string, operand: string, current: string | undefined): string | undefined | false {
  if (option === XARGS_NUL_BATCH_OPTION && !/^\d+$/u.test(operand)) return false;
  if (option === "-n" || option === XARGS_NUL_BATCH_OPTION || option === "--max-args") return operand;
  if (option === "-L" || option === "--max-lines") return undefined;
  return current;
}

function xargsInlineBatchSize(option: string, current: string | undefined): string | undefined {
  if (option.startsWith("--max-args=")) return option.slice("--max-args=".length);
  if (/^-(?:0)?n\d+$/u.test(option)) return option.slice(option.indexOf("n") + 1);
  if (/^-(?:[Ll]|-max-lines=)/u.test(option)) return undefined;
  return current;
}

function isKnownXargsFlag(option: string): boolean {
  return option === "--" || XARGS_STDIN_FLAGS.has(option) || hasInlineLongOptionValue(option, XARGS_OPTIONS_WITH_VALUES) ||
    option.startsWith("--replace=") || option.startsWith("--eof=") || /^-[0rtpx]+$/u.test(option) || /^-[eil].*$/u.test(option) ||
    /^-[IEnLsPd].+/u.test(option) || /^-0n\d+$/u.test(option);
}

function isLiteralRuntimeTemplate(command: string, word: ProgramWord): boolean {
  if (word.runtimeOperand !== undefined) return false;
  if (!word.dynamic) return true;
  const submitted = command.slice(word.start, word.end);
  return submitted === word.value && submitted.includes("{}") && /^[\w./=:+,-]*$/u.test(submitted.replaceAll("{}", ""));
}

function markRuntimePlaceholder(command: string, word: ProgramWord, replacement: string, origin?: RuntimeOperand): ProgramWord {
  if (!replacement || !word.value.includes(replacement)) return word;
  const runtimeOperand = word.runtimeOperand ?? (isLiteralRuntimeTemplate(command, word) ? origin : undefined);
  return { ...word, dynamic: true, singleWord: undefined, runtimeOperand };
}

function optionWrapperChild(name: string, words: readonly ShellWord[], args: readonly string[]): Omit<WrapperSelection, "name"> {
  const index = wrapperProgramIndex(name, args);
  if (index !== undefined) return forwardChild(words, index);
  if (name === "unshare" && !args.some((arg) => UNSHARE_PRINT_OPTIONS.has(arg))) return { children: [{ program: "sh" }], unresolved: words.some(({ dynamic }) => dynamic) };
  return { children: [], unresolved: WRAPPER_OPTION_TABLES.has(name) && words.some(({ dynamic }) => dynamic) };
}

function watchChild(words: readonly ShellWord[], args: readonly string[]): Omit<WrapperSelection, "name"> {
  const program = watchProgram(words);
  if (!program || program === "unknown") return { children: [], unresolved: program === "unknown" };
  if (program.direct) return forwardChild(words, program.index);
  return { children: [{ program: args.slice(program.index).join(" ") }], unresolved: words.some(({ dynamic }) => dynamic) };
}

function watchProgram(words: readonly ShellWord[]): { readonly index: number; readonly direct: boolean } | "unknown" | undefined {
  let direct = false;
  for (let index = 0; index < words.length; index += 1) {
    const word = words[index]!;
    if (word.dynamic) return "unknown";
    if (word.value === "--") return watchOperandAfter(index, direct, words.length);
    if (isWatchProgramOperand(word.value)) return { index, direct };
    const option = watchOption(word.value);
    if (!option) return "unknown";
    if (option.exits) return undefined;
    direct ||= option.direct;
    if (option.takesValue && !isLiteralWatchValue(words[++index])) return "unknown";
  }
  return undefined;
}

function watchOperandAfter(index: number, direct: boolean, length: number) {
  return index + 1 < length ? { index: index + 1, direct } : undefined;
}

function isLiteralWatchValue(word: ShellWord | undefined): boolean {
  return word !== undefined && !word.dynamic;
}

function isWatchProgramOperand(value: string): boolean {
  return !value.startsWith("-") || value === "-";
}

interface WatchOption {
  readonly direct: boolean;
  readonly takesValue?: boolean;
  readonly exits?: boolean;
}

function watchOption(arg: string): WatchOption | undefined {
  if (arg.startsWith("--")) return watchLongOption(arg);
  const flags = arg.slice(1);
  let direct = false;
  for (const [index, flag] of [...flags].entries()) {
    const attached = flags.slice(index + 1);
    if (WATCH_SHORT_VALUE_OPTIONS.has(flag)) return { direct, takesValue: attached === "" };
    if (!WATCH_SHORT_FLAGS.has(flag)) return undefined;
    if (flag === "h" || flag === "V" || flag === "v") return { direct, exits: true };
    if (flag === "d" && attached) return attached === "permanent" ? { direct } : undefined;
    direct ||= flag === "x";
  }
  return { direct };
}

function watchLongOption(arg: string): WatchOption | undefined {
  if (WATCH_LONG_VALUE_OPTIONS.has(arg)) return { direct: false, takesValue: true };
  if (hasInlineLongOptionValue(arg, WATCH_LONG_VALUE_OPTIONS) || arg === "--differences=permanent") return { direct: false };
  if (WATCH_LONG_FLAGS.has(arg)) return { direct: arg === "--exec", exits: arg === "--help" || arg === "--version" };
  return undefined;
}

function wrapperProgramIndex(name: string, args: readonly string[]): number | undefined {
  if (name === "nice") return niceProgramIndex(args);
  if (name === "timeout" || name === "gtimeout") {
    const duration = firstNonOptionIndex(args, TIMEOUT_OPTIONS_WITH_VALUES);
    return duration !== undefined && duration + 1 < args.length ? duration + 1 : undefined;
  }
  if (name === "zutty") {
    const flag = args.indexOf("-e");
    return flag >= 0 ? flag + 1 : undefined;
  }
  const options = WRAPPER_OPTION_TABLES.get(name);
  return options ? firstNonOptionIndex(args, options) : undefined;
}

function forwardChild(words: readonly ShellWord[], index: number): Omit<WrapperSelection, "name"> {
  return { children: [{ words: words.slice(index) }], unresolved: words.slice(0, index).some(({ dynamic }) => dynamic) };
}

const EMPTY_OPTIONS_WITH_VALUES = new Set<string>();
const SCRIPT_OPTIONS_WITH_VALUES = new Set(["-t", "-T", "-I", "-O", "-B", "-E", "-m", "-o", "--log-in", "--log-out", "--log-io", "--log-timing", "--timing", "--echo", "--logging-format", "--output-limit"]);
const XVFB_RUN_OPTIONS_WITH_VALUES = new Set(["-n", "-s", "-f", "-e", "-p", "-w", "--server-num", "--server-args", "--auth-file", "--error-file", "--xauth-protocol", "--wait"]);
const UNSHARE_OPTIONS_WITH_VALUES = new Set(["-S", "--setuid", "-G", "--setgid", "-R", "--root", "-w", "--wd", "--map-user", "--map-group", "--map-users", "--map-groups", "--propagation", "--setgroups", "--monotonic", "--boottime"]);
const UNSHARE_RISKY_OPTION = /^(?:-[A-Za-z]*[Rw]|--(?:root|wd)(?:=|$)|--(?:mount|uts|ipc|net|pid|user|cgroup|time)=)/u;
const UVX_OPTIONS_WITH_VALUES = new Set(["--from", "--with", "--with-editable", "--with-requirements", "--python", "-p", "--index", "--index-url", "--extra-index-url", "--default-index", "--cache-dir", "--directory", "--project", "--config-file"]);
const WRAPPER_OPTIONS_WITH_VALUES = new Set(["-I", "-E", "-n", "-L", "-s", "-P", "-d", "--max-args", "--max-lines", "--max-chars", "--max-procs", "--delimiter"]);
const XARGS_NUL_BATCH_OPTION = "-0n";
const XARGS_OPTIONS_WITH_VALUES = new Set([...WRAPPER_OPTIONS_WITH_VALUES, XARGS_NUL_BATCH_OPTION]);
const SUDO_DOAS_OPTIONS_WITH_VALUES = new Set(["-C", "-T", "-g", "-h", "-p", "-u", "--chdir", "--close-from", "--command-timeout", "--group", "--host", "--prompt", "--user"]);
const COMMAND_BUILTIN_OPTIONS_WITH_VALUES = new Set<string>();
const ENV_OPTIONS_WITH_VALUES = new Set(["-C", "--chdir", "-u", "--unset"]);
const TIMEOUT_OPTIONS_WITH_VALUES = new Set(["-s", "--signal", "-k", "--kill-after"]);
const WATCH_SHORT_VALUE_OPTIONS = new Set(["n", "q", "s"]);
const WATCH_SHORT_FLAGS = new Set("bcdeghprtvVwx");
const WATCH_LONG_VALUE_OPTIONS = new Set(["--interval", "--equexit", "--shots"]);
const WATCH_LONG_FLAGS = new Set(["--beep", "--color", "--differences", "--errexit", "--chgexit", "--exec", "--help", "--precise", "--no-rerun", "--no-title", "--no-wrap", "--version"]);
const UNSHARE_PRINT_OPTIONS = new Set(["-h", "--help", "-V", "--version"]);
const STDIN_FORWARDING_WRAPPERS = new Set(["nice", "time", "timeout", "gtimeout", "unshare"]);
const WRAPPER_OPTION_TABLES: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["time", EMPTY_OPTIONS_WITH_VALUES], ["xvfb-run", XVFB_RUN_OPTIONS_WITH_VALUES],
  ["unshare", UNSHARE_OPTIONS_WITH_VALUES], ["uvx", UVX_OPTIONS_WITH_VALUES],
]);
const PACKAGE_MANAGER_SUBCOMMANDS = new Set(["exec", "x", "dlx"]);
const PACKAGE_SCRIPT_ALIASES = new Set(["start", "stop", "restart", "test"]);
const PACKAGE_MANAGER_OPTIONS_WITH_VALUES = new Set(["-C", "--cwd", "--dir", "--prefix", "--cache", "--userconfig", "--registry", "--global-folder"]);
const PACKAGE_MANAGER_CWD_OPTIONS_WITH_VALUES = new Set(["-C", "--cwd", "--dir", "--prefix"]);
const PACKAGE_MANAGER_CWD_LONG_OPTIONS_WITH_VALUES = [...PACKAGE_MANAGER_CWD_OPTIONS_WITH_VALUES].filter((option) => option.startsWith("--"));
const PACKAGE_EXEC_OPTIONS_WITH_VALUES = new Set(["-p", "--package", "--cache", "--userconfig", "--registry", "--prefix"]);

interface EnvUnwrap {
  readonly index: number;
  readonly split?: { readonly wordIndex: number; readonly offset: number };
}

function unwrapEnv(tokens: readonly string[], startIndex: number): EnvUnwrap {
  let index = startIndex;
  while (index < tokens.length) {
    const step = readEnvUnwrapStep(tokens, index);
    if (step.result) return step.result;
    if (step.nextIndex === undefined) break;
    index = step.nextIndex;
  }
  return { index };
}

function readEnvUnwrapStep(tokens: readonly string[], index: number): { readonly nextIndex?: number; readonly result?: EnvUnwrap } {
  const token = tokens[index] ?? "";
  if (token === "--") return { result: { index: index + 1 } };
  if (token === "-S" || token === "--split-string") {
    return { result: { index: index + 2, split: { wordIndex: index + 1, offset: 0 } } };
  }
  if (token.startsWith("--split-string=")) {
    return { result: { index: index + 1, split: { wordIndex: index, offset: "--split-string=".length } } };
  }
  if (token.startsWith("-S") && token.length > 2) {
    return { result: { index: index + 1, split: { wordIndex: index, offset: 2 } } };
  }
  if (ENV_OPTIONS_WITH_VALUES.has(token)) return { nextIndex: index + 2 };
  if (hasInlineLongOptionValue(token, ENV_OPTIONS_WITH_VALUES) || token.startsWith("-") || isEnvAssignment(token)) return { nextIndex: index + 1 };
  return {};
}

function skipPrefixWrapper(commandName: string, tokens: readonly string[], startIndex: number): number {
  const optionsWithValues = commandName === "sudo" || commandName === "doas"
    ? SUDO_DOAS_OPTIONS_WITH_VALUES
    : COMMAND_BUILTIN_OPTIONS_WITH_VALUES;
  let index = startIndex;
  while (index < tokens.length) {
    const token = tokens[index] ?? "";
    if (token === "--") {
      index += 1;
      break;
    }
    if (isEnvAssignment(token)) {
      index += 1;
      continue;
    }
    if (optionsWithValues.has(token)) {
      index += 2;
      continue;
    }
    if (hasInlineLongOptionValue(token, optionsWithValues)) {
      index += 1;
      continue;
    }
    if (token.startsWith("-") && token !== "-") {
      index += 1;
      continue;
    }
    break;
  }
  return index;
}

const FIND_PREDICATES_WITH_VALUE = new Set([
  "-amin", "-anewer", "-atime", "-cmin", "-cnewer", "-ctime", "-fls", "-fprint", "-fprint0", "-fstype",
  "-gid", "-group", "-ilname", "-iname", "-inum", "-ipath", "-iregex", "-iwholename", "-links", "-lname",
  "-maxdepth", "-mindepth", "-mmin", "-mtime", "-name", "-newer", "-path", "-perm", "-printf", "-regex",
  "-regextype", "-samefile", "-size", "-type", "-uid", "-used", "-user", "-wholename", "-xtype",
]);
const FIND_PREDICATES_WITHOUT_VALUE = new Set([
  "-a", "-and", "-daystart", "-delete", "-depth", "-empty", "-executable", "-false", "-follow", "-ignore_readdir_race", "-mount",
  "-noignore_readdir_race", "-nogroup", "-noleaf", "-not", "-nouser", "-o", "-or", "-print", "-print0", "-prune", "-quit",
  "-readable", "-true", "-writable", "-xdev", "-ls",
]);

function findPredicateArity(value: string): number | undefined {
  if (value === "-fprintf") return 2;
  if (FIND_PREDICATES_WITH_VALUE.has(value) || /^-newer[acmBt][acmBt]$/u.test(value)) return 1;
  if (FIND_PREDICATES_WITHOUT_VALUE.has(value) || isFindExpressionToken(value)) return 0;
  return undefined;
}

function findExecChildren(command: string, words: readonly ProgramWord[]): Omit<WrapperSelection, "name"> {
  const children: ForwardedChild[] = [];
  if (!words.some(({ value }) => FIND_EXEC_OPTIONS.has(value))) return { children, unresolved: false };
  const roots = findPathOperands(words);
  const lastRoot = roots.at(-1)?.word;
  const findRoots = roots.filter(({ word }) => !word?.dynamic).map(({ rawPath }) => rawPath);
  let unresolved = roots.some(({ word }) => Boolean(word?.dynamic));
  const start = lastRoot ? words.indexOf(lastRoot) + 1 : findExpressionWithoutPaths(words);
  for (let index = start; index < words.length;) {
    const option = words[index];
    if (!option || option.dynamic) return { children, unresolved: true };
    if (!FIND_EXEC_OPTIONS.has(option.value)) {
      const arity = findPredicateArity(option.value);
      if (arity === undefined || index + arity >= words.length) return { children, unresolved: true };
      unresolved ||= hasOpenFindPredicate(words, index, arity);
      index += arity + 1;
      continue;
    }
    const { end, child } = collectFindExecChild(command, words, index + 1, findRoots);
    index = end + 1;
    if (child) children.push(child);
    else unresolved = true;
  }
  return { children, unresolved };
}

function hasOpenFindPredicate(words: readonly ProgramWord[], index: number, arity: number): boolean {
  return words.slice(index + 1, index + arity + 1).some((word) => word.dynamic && !word.singleWord);
}

function collectFindExecChild(command: string, words: readonly ProgramWord[], start: number, findRoots: readonly string[]): { readonly end: number; readonly child?: ForwardedChild } {
  const args: ShellWord[] = [];
  let end = start;
  for (; end < words.length; end += 1) {
    const word = words[end];
    if (!word || isFindExecTerminator(word, args.at(-1))) break;
    args.push(markRuntimePlaceholder(command, word, "{}", { findRoots: word.value === "{}" ? findRoots : [] }));
  }
  if (!args.length || args[0]?.value.includes("{}")) return { end };
  return { end, child: { words: args, ...(end >= words.length ? { runtimeArguments: "unresolved" } : {}) } };
}

function findExpressionWithoutPaths(words: readonly ShellWord[]): number {
  const start = words.findIndex(({ value }) => value !== "--" && !FIND_GLOBAL_SYMLINK_OPTIONS.has(value));
  return start < 0 ? words.length : start;
}

function isFindExecTerminator(word: ShellWord, previous: ShellWord | undefined): boolean {
  return !word.dynamic && (word.value === ";" || word.value === String.raw`\;` || (word.value === "+" && previous?.value === "{}"));
}

function niceProgramIndex(args: readonly string[]): number | undefined {
  let index = 0;
  while (index < args.length) {
    const arg = args[index] ?? "";
    if (arg === "-n" || arg === "--adjustment") {
      index += 2;
      continue;
    }
    if (arg.startsWith("--adjustment=") || isNegativeIntegerOption(arg)) {
      index += 1;
      continue;
    }
    return arg === "--" ? index + 1 : index;
  }
  return undefined;
}

function isNegativeIntegerOption(arg: string): boolean {
  if (arg.length <= 1 || !arg.startsWith("-")) {
    return false;
  }
  for (let index = 1; index < arg.length; index += 1) {
    if (!isAsciiDigit(arg[index] ?? "")) {
      return false;
    }
  }
  return true;
}

function scriptChild(words: readonly ShellWord[], args: readonly string[]): Omit<WrapperSelection, "name"> {
  for (const [index, arg] of args.entries()) {
    if (arg === "--command" || /^-[A-Za-z]*c$/u.test(arg)) {
      const operand = words[index + 1];
      return { children: [{ program: operand?.value ?? "sh" }], unresolved: !operand || words.slice(0, index + 2).some(({ dynamic }) => dynamic) };
    }
    if (arg.startsWith("--command=")) {
      return { children: [{ program: arg.slice("--command=".length) }], unresolved: words.slice(0, index + 1).some(({ dynamic }) => dynamic) };
    }
  }
  const file = firstNonOptionIndex(args, SCRIPT_OPTIONS_WITH_VALUES);
  if (file !== undefined && file + 1 < words.length) return forwardChild(words, file + 1);
  return { children: [{ program: "sh" }], unresolved: words.some(({ dynamic }) => dynamic) };
}

function unshareMovesCommand(args: readonly string[]): boolean {
  return args.slice(0, firstNonOptionIndex(args, UNSHARE_OPTIONS_WITH_VALUES)).some((arg) => UNSHARE_RISKY_OPTION.test(arg));
}

function packageRunnerChild(words: readonly ShellWord[], args: readonly string[]): Omit<WrapperSelection, "name"> {
  let index = 0;
  while (index < args.length) {
    const arg = args[index] ?? "";
    const call = packageRunnerCallOperand(args, index, arg);
    if (call) {
      return { children: call.program === undefined ? [] : [{ program: call.program }],
        unresolved: call.program === undefined || words.slice(0, call.nextIndex).some(({ dynamic }) => dynamic) };
    }
    if (arg === "--" || !arg.startsWith("-") || arg === "-") break;
    index += PACKAGE_EXEC_OPTIONS_WITH_VALUES.has(arg) ? 2 : 1;
  }
  const command = firstNonOptionIndex(args, PACKAGE_EXEC_OPTIONS_WITH_VALUES);
  return command === undefined ? { children: [], unresolved: words.some(({ dynamic }) => dynamic) } : forwardChild(words, command);
}

function packageRunnerCallOperand(args: readonly string[], index: number, arg: string): { readonly program?: string; readonly nextIndex: number } | undefined {
  if (arg === "-c" || arg === "--call") return { program: args[index + 1], nextIndex: index + 2 };
  if (arg.startsWith("--call=")) return { program: arg.slice("--call=".length), nextIndex: index + 1 };
  if (arg.startsWith("-c") && arg.length > 2) return { program: arg.slice(2), nextIndex: index + 1 };
  return undefined;
}

function packageManagerSubcommand(args: readonly string[]): { readonly name: string; readonly index: number } | undefined {
  const subcommandIndex = firstNonOptionIndex(args, PACKAGE_MANAGER_OPTIONS_WITH_VALUES);
  if (subcommandIndex === undefined) {
    return undefined;
  }
  return { name: args[subcommandIndex] ?? "", index: subcommandIndex };
}

function firstNonOptionIndex(args: readonly string[], optionsWithValues: ReadonlySet<string>): number | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") {
      return index + 1 < args.length ? index + 1 : undefined;
    }
    if (optionsWithValues.has(arg)) {
      index += 1;
      continue;
    }
    if (hasInlineLongOptionValue(arg, optionsWithValues)) {
      continue;
    }
    if (arg.startsWith("-") && arg !== "-") {
      continue;
    }
    return index;
  }
  return undefined;
}

function joinTokensAsCommand(tokens: readonly string[]): string | undefined {
  return tokens.length > 0 ? tokens.map(quoteCommandToken).join(" ") : undefined;
}

function hardDeniedDiskReason(commandName: string, args: readonly string[]): string | undefined {
  if (commandName === "diskutil" && args.some((arg) => DISKUTIL_HARD_DENIED_SUBCOMMANDS.has(arg.toLowerCase()))) {
    return "Disk formatting/raw disk operation is denied.";
  }
  if (commandName.startsWith("mkfs") || commandName === "fdisk") {
    return "Disk formatting/raw disk operation is denied.";
  }
  if (commandName === "dd" && args.some(isDdBlockDeviceOperand)) {
    return "dd access to block devices is denied.";
  }
  return undefined;
}

function invocationPathOperands(commandName: string | undefined, args: readonly string[], words: readonly ShellWord[]): readonly PathOperand[] {
  if (!commandName) return [];
  if (GREP_COMMANDS.has(commandName)) return grepPathOperands(args, words, commandName === "rg");
  if (commandName === "find") return findPathOperands(words);
  if (commandName === "head") {
    const first = firstNonOptionIndex(args, HEAD_COUNT_OPTIONS);
    return first === undefined ? [] : words.slice(first).map((word) => ({ rawPath: word.value, word }));
  }
  if (commandName === "tee") {
    return words.filter(({ value }) => !value.startsWith("-")).map((word) => ({ rawPath: word.value, word }));
  }
  const paths = extractLikelyPathOperands(commandName, args);
  return paths ? paths.map((rawPath) => ({ rawPath })) : genericPathOperands(commandName, words);
}

function extractLikelyPathOperands(commandName: string, args: readonly string[]): readonly string[] | undefined {
  const operands = args;
  if (TEST_COMMANDS.has(commandName)) {
    return testPathOperands(operands);
  }
  switch (commandName) {
    case "cd": {
      const directories = operands.filter((arg) => !arg.startsWith("-"));
      return directories.length > 0 ? directories : ["~"];
    }
    case "sed": {
      const sed = readSedCall(operands.map((value) => ({ value, dynamic: false })));
      return uniqueStrings([...sed.inputs, ...sed.files, ...sed.reads, ...sed.writes]);
    }
    case "awk":
      return uniqueStrings([...awkPathOperands(operands), ...readAwkPrograms(operands).reads, ...awkOutputFiles(operands)]);
    case "dd":
      return ddPathOperands(operands);
    case "shasum":
      return checksumPathOperands(operands);
    case "curl": {
      const access = curlFileAccess(operands);
      return uniqueStrings([...access.reads, ...access.writes]);
    }
    default: {
      const effects = utilityEffects(commandName, operands);
      return effects?.length ? uniqueStrings(effects.map(({ rawPath }) => rawPath)) : undefined;
    }
  }
}

function genericPathOperands(commandName: string, args: readonly ShellWord[]): readonly PathOperand[] {
  if (
    READ_COMMANDS.has(commandName) ||
    ADDITIONAL_READ_COMMANDS.has(commandName) ||
    LIST_COMMANDS.has(commandName) ||
    COPY_COMMANDS.has(commandName) ||
    ARCHIVE_COMMANDS.has(commandName) ||
    WRITE_COMMANDS.has(commandName) ||
    METADATA_EDIT_COMMANDS.has(commandName) ||
    PATH_MUTATION_COMMANDS.has(commandName)
  ) {
    return args.filter(({ value }) => !value.startsWith("-") && !value.includes("=")).map((word) => ({ rawPath: word.value, word }));
  }
  return [];
}

const HEAD_COUNT_OPTIONS = new Set(["-n", "--lines", "-c", "--bytes"]);

function grepPathOperands(args: readonly string[], words: readonly ShellWord[], recursiveByDefault: boolean): readonly PathOperand[] {
  const split = splitGrepArgs(args, recursiveByDefault);
  const paths: PathOperand[] = split.pathArguments.map(({ value, index }) => ({ rawPath: value, word: words[index] }));
  if (split.operands.length === 0 && (recursiveByDefault || split.options.some(isGrepRecursiveFlag))) {
    paths.unshift({ rawPath: ".", word: null });
  }
  return paths;
}

const FIND_GLOBAL_SYMLINK_OPTIONS = new Set(["-H", "-L", "-P"]);

function findPathOperands(words: readonly ShellWord[]): readonly PathOperand[] {
  const paths: PathOperand[] = [];
  let afterDoubleDash = false;
  for (const word of words) {
    const arg = word.value;
    if (!afterDoubleDash && paths.length === 0 && FIND_GLOBAL_SYMLINK_OPTIONS.has(arg)) {
      continue;
    }
    if (!afterDoubleDash && arg === "--") {
      afterDoubleDash = true;
      continue;
    }
    if (isFindExpressionToken(arg) || (!afterDoubleDash && arg.startsWith("-"))) {
      break;
    }
    if (afterDoubleDash && paths.length > 0 && arg.startsWith("-")) {
      break;
    }
    paths.push({ rawPath: arg, word });
  }
  return paths.length > 0 ? paths : [{ rawPath: ".", word: null }];
}

function findFollowsSymlinks(args: readonly string[]): boolean {
  for (const arg of args) {
    if (arg === "--" || (!FIND_GLOBAL_SYMLINK_OPTIONS.has(arg) && (arg.startsWith("-") || isFindExpressionToken(arg)))) {
      return false;
    }
    if (arg === "-L") {
      return true;
    }
    if (!FIND_GLOBAL_SYMLINK_OPTIONS.has(arg)) {
      return false;
    }
  }
  return false;
}

function isFindExpressionToken(arg: string): boolean {
  return arg === "(" || arg === ")" || arg === "!" || arg === ",";
}

function isChecksumCheckOption(arg: string): boolean {
  return arg === "--check" || (!arg.startsWith("--") && arg.startsWith("-") && arg.includes("c"));
}

function checksumPathOperands(args: readonly string[]): readonly string[] {
  const paths: string[] = [];
  let afterOptions = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (!afterOptions && arg === "--") {
      afterOptions = true;
    } else if (!afterOptions && (arg === "--algorithm" || /^-[bctUw]*a$/u.test(arg))) {
      index += 1;
    } else if (afterOptions || !arg.startsWith("-")) {
      paths.push(arg);
    }
  }
  return paths;
}

function ddPathOperands(args: readonly string[]): readonly string[] {
  return args.flatMap((arg) => {
    const path = ddOperandPath(arg);
    return path ? [path] : [];
  });
}

function ddOperandPath(arg: string): string | undefined {
  return arg.startsWith("if=") || arg.startsWith("of=") ? arg.slice(3) : undefined;
}

function isDdBlockDeviceOperand(arg: string): boolean {
  return ddOperandPath(arg)?.startsWith("/dev/") ?? false;
}

const TEST_UNARY_FILE_OPERATORS = new Set(["-b", "-c", "-d", "-e", "-f", "-g", "-G", "-h", "-k", "-L", "-N", "-O", "-p", "-r", "-s", "-S", "-u", "-w", "-x"]);
const TEST_BINARY_FILE_OPERATORS = new Set(["-nt", "-ot", "-ef"]);

function testPathOperands(args: readonly string[]): readonly string[] {
  const operands: (string | undefined)[] = [];
  for (let index = 0; index < args.length; index += 1) {
    if (TEST_UNARY_FILE_OPERATORS.has(args[index]!)) operands.push(args[index + 1]);
    if (TEST_BINARY_FILE_OPERATORS.has(args[index]!)) operands.push(args[index - 1], args[index + 1]);
  }
  return operands.filter((arg): arg is string => arg !== undefined && arg !== "]" && arg !== "]]" && !isShellControlToken(arg));
}

type StaticCopy = NonNullable<ReturnType<typeof staticCopyCall>>;

function classifyCopyWithDestination(context: ExecutableSegmentClassificationContext, call: StaticCopy, destination: string, reason: string): UnownedClassification {
  const plan: TreePlan = {
    kind: "copy", destination, mode: call.mode, followsLinks: call.followsLinks, wholeFolders: call.recursive,
    trailingSlash: context.commandName === "rsync" ? "contents" : "either",
    ...(call.keepsPath ? { keepsPath: true } : {}),
    ...(call.excludes.length > 0 ? { excludes: call.excludes } : {}),
    ...(call.links ? { links: call.links } : {}),
  };
  const written = [destination, ...call.writes];
  const last = lastCopyDestination(context.operands, destination);
  const named = context.operands.flatMap((operand) => copyOperandEffects(operand, call, last, plan));
  const unnamed = (paths: readonly string[], action: "read" | "write") => paths.filter((rawPath) => !named.some((effect) => effect.rawPath === rawPath && effect.action === action)).map((rawPath) => ({ rawPath, action }));
  const linked = (call.linkedFolders ?? []).map((rawPath) => ({ rawPath, action: "write" as const, tree: { kind: "archive" as const } }));
  const effects: readonly UnownedPathEffect[] = [...named, ...unnamed(call.reads, "read"), ...unnamed(written, "write"), ...linked];
  const unsafe = context.credentialAccess || isOutsideishMutation(written);
  return segmentClassification(context, {
    kind: "write",
    primaryAction: "write",
    risk: context.credentialAccess ? "dangerous" : mutationRisk(written),
    reason,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: unsafe,
    requiresUserDecision: unsafe,
    credentialAccess: context.credentialAccess,
    targetPaths: uniqueStrings(effects.map(({ rawPath }) => rawPath)),
    pathAccesses: [...effects, ...pathAccessesForAction(context.inputRedirectionTargets, "read")],
  });
}

function copyOperandEffects(operand: PathOperand, call: StaticCopy, last: PathOperand | undefined, plan: TreePlan): readonly UnownedPathEffect[] {
  const { rawPath } = operand;
  if (operand === last || call.writes.includes(rawPath)) return [{ ...operand, action: "write" }];
  if (!call.sources.includes(rawPath)) return call.reads.includes(rawPath) ? [{ ...operand, action: "read" }] : [];
  const read: UnownedPathEffect = { ...operand, action: "read", tree: plan };
  if (!call.hardLinks) return [read];
  return [read, { ...operand, action: "write", ...(call.recursive ? { tree: { kind: "archive" } } : {}) }];
}

function isRecursiveForceRm(args: readonly string[]): boolean {
  let recursive = false;
  let force = false;

  for (const arg of args) {
    const normalized = arg.toLowerCase();
    if (normalized === "--") {
      break;
    }
    if (!normalized.startsWith("-") || normalized === "-") {
      continue;
    }
    if (normalized === "--recursive") {
      recursive = true;
      continue;
    }
    if (normalized === "--force") {
      force = true;
      continue;
    }
    if (normalized.startsWith("--")) {
      continue;
    }

    const shortFlags = normalized.slice(1);
    recursive = recursive || shortFlags.includes("r");
    force = force || shortFlags.includes("f");
  }

  return recursive && force;
}

function hasRsyncDeleteOption(args: readonly string[]): boolean {
  return args.some((arg) => arg === "--delete" || arg.startsWith("--delete-") || arg.startsWith("--delete="));
}

function credentialOperandLabel(operand: string | undefined): string {
  if (operand === undefined) {
    return "";
  }
  const shown = operand.length > 80 ? `${operand.slice(0, 77)}...` : operand;
  return `: '${shown}'`;
}

function isGrepCommand(commandName: string | undefined): boolean {
  return commandName !== undefined && GREP_COMMANDS.has(commandName);
}

function isReadLikeCommand(commandName: string): boolean {
  return READ_COMMANDS.has(commandName) || ADDITIONAL_READ_COMMANDS.has(commandName) || GREP_COMMANDS.has(commandName);
}

function isDynamicExecutableName(commandName: string): boolean {
  for (const character of commandName) {
    if (DYNAMIC_EXECUTABLE_NAME_CHARS.has(character)) {
      return true;
    }
  }
  return false;
}

const NAMES_CREDENTIAL_REVIEW = "The code names a file that can hold credentials, and GuardMe cannot tell what the code does with it.";

function codeSecretUse(code: string): LiteralUse | undefined {
  return secretUse(code, containsCredentialLikeLiteral, (text) => classifyShellCommand(text).credentialAccess);
}

function mayExposeSecret(text: string): boolean {
  if (codeSecretUse(text) === "read" || runsCloudCli(text)) return true;
  const substituted = `: "${text.replaceAll('"', "")}"`;
  return [text, substituted].some((command) => {
    const { hardDenied, inspectionError: unread } = classifyShellCommand(command);
    return hardDenied && (unread === undefined || (/\$\(|`/u.test(text) && containsCredentialLikeLiteral(text)));
  });
}

function containsCredentialLikeLiteral(value: string): boolean {
  const lower = value.toLowerCase();
  return containsProtectedEnvPathReference(lower) || containsCredentialStoreLiteral(lower);
}

export function containsCredentialStoreLiteral(value: string): boolean {
  const lower = value.toLowerCase();
  return CREDENTIAL_LITERAL_MARKERS.some((marker) => containsCredentialStoreMarker(lower, marker));
}

function containsCredentialStoreMarker(lower: string, marker: string): boolean {
  let index = lower.indexOf(marker);
  while (index >= 0) {
    const previous = lower[index - 1] ?? "";
    const isPartOfName = marker.startsWith(".") && (isAsciiLetter(previous) || isAsciiDigit(previous));
    if (!isPartOfName && !namesOtherFolder(marker, lower.slice(index + marker.length))) {
      return true;
    }
    index = lower.indexOf(marker, index + 1);
  }
  return false;
}

export function containsProtectedEnvReference(value: string): boolean {
  return containsProtectedEnvPathReference(value.toLowerCase());
}

const ENV_READS_BY_INTERPRETER: readonly (readonly [RegExp, RegExp])[] = [
  [/^python[\d.]*$/u, /\bgetenv\s*\(|\benviron\b/u],
  [/^ruby$/u, /(?<![\w:])ENV\b/u],
  [/^perl$/u, /[%$]ENV\b/u],
  [/^php$/u, /\bgetenv\s*\(|\$_ENV\b|\$_SERVER\b/u],
  [/^(?:node|nodejs)$/u, /\bDeno\.env\b|\bBun\.env\b/u],
];

export const PROCESS_ENVIRONMENT_FILE = /\/proc\/(?:\d+|self|thread-self)\/(?:task\/\d+\/)?environ(?![\w.-])/u;

function containsEnvDumpLiteral(value: string, interpreter = ""): boolean {
  const lower = value.toLowerCase();
  return ENV_DUMP_INLINE_CODE_MARKERS.some((marker) => lower.includes(marker)) ||
    ENV_READS_BY_INTERPRETER.some(([name, reads]) => name.test(interpreter) && reads.test(value));
}

export function isCredentialLikePath(pathValue: string): boolean {
  const lower = pathValue.toLowerCase();
  return (
    isProtectedEnvPathOperand(lower) ||
    lower.startsWith(".npmrc") ||
    lower.includes("/.npmrc") ||
    lower.startsWith(".pypirc") ||
    lower.includes("/.pypirc") ||
    lower.startsWith(".netrc") ||
    lower.includes("/.netrc") ||
    credentialFolder(lower) !== undefined ||
    isPrivateKeyFilePath(lower) ||
    lower.startsWith(".config/gcloud") ||
    lower.includes("~/.config/gcloud") ||
    lower.includes("/.config/gcloud") ||
    lower.endsWith("/.docker/config.json") ||
    (/[^/]\.[^./]+$/u.test(lower) && secretNaming(lower) === "secret")
  );
}

export function isCredentialOnlyByKeyword(pathValue: string): boolean {
  return (isCredentialLikePath(pathValue) || secretNaming(pathValue) !== undefined) && !isCredentialLikePath(pathValue.replace(/credential|secret|token/giu, "x"));
}

function isProtectedEnvPathOperand(pathValue: string): boolean {
  return pathValue
    .replaceAll("\\", "/")
    .split("/")
    .filter(Boolean)
    .some(isProtectedEnvFileSegment);
}

function containsProtectedEnvPathReference(value: string): boolean {
  const normalized = value.replaceAll("\\", "/");
  for (let index = 0; index < normalized.length; index += 1) {
    if (!normalized.startsWith(".env", index) || !envReferenceHasLeftBoundary(normalized, index)) {
      continue;
    }
    const end = envReferenceSegmentEnd(normalized, index);
    if (isProtectedEnvFileSegment(normalized.slice(index, end))) {
      return true;
    }
  }
  return false;
}

function envReferenceSegmentEnd(value: string, start: number): number {
  let end = start;
  while (end < value.length && !isEnvReferenceSegmentBoundary(value[end] ?? "")) {
    end += 1;
  }
  return end;
}

function isEnvReferenceSegmentBoundary(character: string): boolean {
  return ENV_REFERENCE_SEGMENT_BOUNDARY_CHARS.has(character) || isShellWhitespace(character);
}

function isGitPath(pathValue: string): boolean {
  const segments = trimTrailingSlashes(pathValue.replaceAll("\\", "/"))
    .split("/")
    .filter(Boolean);
  return segments.includes(".git");
}

function trimTrailingSlashes(value: string): string {
  let endIndex = value.length;
  while (endIndex > 0 && value[endIndex - 1] === "/") {
    endIndex -= 1;
  }
  return value.slice(0, endIndex);
}

export function isNullOutputSink(target: string): boolean {
  return target === "/dev/null";
}

function mutationRisk(targetPaths: readonly string[]): RiskLevel {
  return isOutsideishMutation(targetPaths) ? "dangerous" : "medium";
}

function isOutsideishMutation(targetPaths: readonly string[]): boolean {
  return targetPaths.some(
    (target) => target.startsWith("/") || target.startsWith("~") || target.startsWith("..") || target.includes("/../") || target.includes("$"),
  );
}

function outsideishTargetPresent(targetPaths: readonly string[]): boolean {
  return targetPaths.some((target) => target.startsWith("/") || target.startsWith("~") || target.startsWith("..") || target.includes("$"));
}

function looksLikeRename(targetPaths: readonly string[]): boolean {
  if (targetPaths.length !== 2) {
    return false;
  }
  return dirname(targetPaths[0] ?? "") === dirname(targetPaths[1] ?? "") && basename(targetPaths[0] ?? "") !== basename(targetPaths[1] ?? "");
}

const DESTRUCTIVE_INLINE_CODE_MARKERS = [
  "rmtree",
  "rmsync",
  "rmdirsync",
  "unlinksync",
  "rm_rf",
  "rm_r(",
  "os.remove",
  "os.unlink",
  "os.rmdir",
  "unlink(",
] as const;

function looksDestructiveButAmbiguous(commandName: string, args: readonly string[]): boolean {
  if (commandName === "git") {
    const words = commandArguments("git", args);
    return words[0] === "clean" && words.some((word) => word.includes("f"));
  }
  if (!INLINE_CODE_INTERPRETERS.has(commandName)) {
    return false;
  }
  return args.some((arg) => {
    const lower = arg.toLowerCase();
    return DESTRUCTIVE_INLINE_CODE_MARKERS.some((marker) => lower.includes(marker));
  });
}

const AWK_OPTIONS_WITH_VALUES = new Set(["-F", "-v", "-W", "--field-separator", "--assign"]);

type AwkOptionConsumption = {
  skippedArguments: number;
  providesProgram: boolean;
};

function awkPathOperands(args: readonly string[]): readonly string[] {
  const operands: string[] = [];
  let programSeen = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") {
      continue;
    }
    const consumption = consumeAwkOption(args, index, operands);
    if (consumption) {
      index += consumption.skippedArguments;
      programSeen ||= consumption.providesProgram;
      continue;
    }
    if (arg.startsWith("-") && arg !== "-") {
      continue;
    }
    if (!programSeen) {
      programSeen = true;
      continue;
    }
    if (!arg.includes("=")) {
      operands.push(arg);
    }
  }
  return operands;
}

function awkOutputFiles(args: readonly string[]): readonly string[] {
  return uniqueStrings(readAwkPrograms(args).writes);
}

function consumeAwkOption(args: readonly string[], index: number, operands: string[]): AwkOptionConsumption | undefined {
  const arg = args[index] ?? "";
  if (arg === "-f" || arg === "--file") {
    pushPathOperand(operands, args[index + 1]);
    return { skippedArguments: 1, providesProgram: true };
  }
  if (arg.startsWith("--file=")) {
    pushPathOperand(operands, arg.slice("--file=".length));
    return { skippedArguments: 0, providesProgram: true };
  }
  if (AWK_OPTIONS_WITH_VALUES.has(arg)) {
    return { skippedArguments: 1, providesProgram: false };
  }
  return undefined;
}

function pushPathOperand(operands: string[], operand: string | undefined): void {
  if (operand && operand !== "-") {
    operands.push(operand);
  }
}

const RUNNER_VARIABLES: ReadonlySet<string> = new Set([
  "PATH", "BASH_ENV", "ENV", "SHELLOPTS", "PROMPT_COMMAND",
  "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT",
  "NODE_OPTIONS", "PERL5OPT", "RUBYOPT", "PYTHONSTARTUP", "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS",
  "GIT_SSH", "GIT_SSH_COMMAND", "GIT_EXEC_PATH", "GIT_ASKPASS", "SSH_ASKPASS",
  "RUSTC_WRAPPER",
]);

export function isRunnerVariable(name: string): boolean {
  return RUNNER_VARIABLES.has(name) || name.startsWith("DYLD_");
}

export function isEnvAssignment(value: string): boolean {
  const equalsIndex = value.indexOf("=");
  return equalsIndex > 0 && isShellIdentifier(value.slice(0, equalsIndex));
}

function isPrivateKeyFilePath(pathValue: string): boolean {
  const segments = trimTrailingSlashes(pathValue).split("/").filter(Boolean);
  const fileName = segments.at(-1) ?? "";
  return PRIVATE_KEY_FILE_NAMES.has(fileName);
}

function envReferenceHasLeftBoundary(value: string, index: number): boolean {
  return index === 0 || ENV_REFERENCE_LEFT_BOUNDARY_CHARS.has(value[index - 1] ?? "") || isShellWhitespace(value[index - 1] ?? "");
}

const ENV_REFERENCE_LEFT_BOUNDARY_CHARS = new Set(["'", "\"", "`", "(", "<", ">", "=", ":", ",", "/"]);
const ENV_REFERENCE_SEGMENT_BOUNDARY_CHARS = new Set(["'", "\"", "`", "(", ")", "<", ">", ":", ",", ";", "/", "=", "&", "|"]);

function hasInlineLongOptionValue(arg: string, optionsWithValues: ReadonlySet<string>): boolean {
  for (const option of optionsWithValues) {
    if (option.startsWith("--") && arg.startsWith(`${option}=`)) {
      return true;
    }
  }
  return false;
}


function isAsciiOctalDigit(character: string): boolean {
  const codePoint = character.codePointAt(0);
  return codePoint !== undefined && codePoint >= 48 && codePoint <= 55;
}

function isAsciiHexDigit(character: string): boolean {
  const codePoint = character.codePointAt(0);
  return codePoint !== undefined && ((codePoint >= 48 && codePoint <= 57) || (codePoint >= 65 && codePoint <= 70) || (codePoint >= 97 && codePoint <= 102));
}

function isShellLineSeparator(character: string): boolean {
  return character === "\n" || character === "\r";
}

function isShellSegmentBoundaryToken(token: string, atCommandPosition: boolean): boolean {
  return (
    SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(token) ||
    token === ")" ||
    (atCommandPosition && token === "}") ||
    (atCommandPosition && SHELL_COMMAND_POSITION_BOUNDARY_TOKENS.has(token))
  );
}

function isShellControlToken(token: string): boolean {
  return (
    SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(token) ||
    SHELL_CLOSING_SEGMENT_BOUNDARY_TOKENS.has(token) ||
    SHELL_COMMAND_POSITION_BOUNDARY_TOKENS.has(token)
  );
}

function uniqueStrings(values: readonly string[]): readonly string[] {
  return [...new Set(values)];
}

function uniquePolicyActions(values: readonly PolicyAction[]): readonly PolicyAction[] {
  return [...new Set(values)];
}
