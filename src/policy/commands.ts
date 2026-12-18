import { basename, dirname, isAbsolute, join } from "node:path";

import type { PolicyAction, RiskLevel } from "./action.ts";
import { curlFileAccess } from "./curl.ts";
import { credentialScanArgs, isGrepRecursiveFlag, splitGrepArgs } from "./grep-args.ts";
import { prepareShellHeredocs, type HeredocInput, type PreparedHeredocs } from "./heredocs.ts";
import { containsCredentialKeyword, isProtectedEnvFileSegment } from "./sensitive-paths.ts";
import { isAsciiDigit, isAsciiLetter, isShellIdentifier } from "./shell-identifiers.ts";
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
  /** Shell test operand (`test -d x`, `[ -e x ]`): only existence or metadata is observed. */
  readonly existenceOnly?: boolean;
  /** `cd` operand: later relative paths resolve there, so it keeps the project boundary. */
  readonly directoryChange?: boolean;
  /** A redirect occurrence, retained even when another occurrence has the same path and action. */
  readonly fileRedirect?: true;
  /** A file redirect whose target could not be bound to one checked pathname. */
  readonly unresolvedRedirect?: boolean;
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
  /** Ordered operand and file redirect occurrences. */
  readonly pathAccesses: readonly CommandPathAccess[];
  readonly credentialAccess: boolean;
  readonly indirectFileReview?: string;
  readonly review?: { readonly mode: "once"; readonly reason: string; readonly checksVisibleCode?: true };
  readonly inspectionError?: InspectionError;
  /** Consent cannot authorize possible file effects of unbound runtime operands. */
  readonly uncheckedRuntimeOperands?: true;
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
  /** Null for an implicit path; undefined for string-only operand projections. */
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

// Only deliberately substituted operands carry this provenance. Ordinary shell
// expansion and unselected program words still use the hard inspection gates.
type RuntimeOperand = "stdin" | { readonly findRoots: readonly string[] };
type RuntimeArguments = "append" | "append-one" | "replacement" | "unresolved";
type ProgramWord = ShellWord & { readonly singleWord?: true; readonly runtimeOperand?: RuntimeOperand };
type SubstitutionSpan = Pick<ShellSubcommand, "start" | "end">;
type ShellLexeme = ProgramWord & {
  readonly syntax?: true;
  readonly arithmeticCarrier?: true;
  readonly substitutionSpans?: readonly SubstitutionSpan[];
};

interface ShellTokenizerState {
  tokens: ShellLexeme[];
  current: string;
  start?: number;
  dynamic: boolean;
  otherExpansion?: true;
  substitutionSpans?: SubstitutionSpan[];
  uncertainWordBoundary?: true;
  processSubstitutionEnd?: number;
  quotedWord?: boolean;
  quote?: ShellQuote;
  ansiCQuote: boolean;
  index: number;
  error?: string;
}

interface LexicalSegment {
  readonly tokens: readonly ShellLexeme[];
  readonly piped: boolean;
  readonly expandedFunction?: true;
}

type SourceInspector = (kind: "shell" | "inline" | "stdin", text: string) => void;

interface ShellSubcommandScanState {
  subcommands: ShellSubcommand[];
  quote?: ShellQuote;
  escaped: boolean;
  index: number;
}

interface BalancedParenthesisScanState {
  depth: number;
  quote?: ShellQuote;
  escaped: boolean;
  index: number;
}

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
  readonly cloudCliLiteralAccess: boolean;
  readonly envDumpLiteralAccess: boolean;
}

interface ExecutableSegmentClassificationContext extends SegmentClassificationContext {
  readonly commandName: string;
}

type SegmentClassificationOptions = Omit<ClassificationOptions, "rawCommand" | "targetPaths"> & {
  readonly targetPaths?: readonly string[];
};

export const UNRESOLVED_REDIRECT_REASON = "GuardMe could not safely resolve a shell redirect filename; write the path literally.";
const DYNAMIC_EXECUTABLE_REASON = "Shell-expanded command names are denied because GuardMe cannot safely classify the executable.";

const CLOUD_CLI_COMMANDS = new Set(["aws", "az", "gcloud"]);
const ENVIRONMENT_DUMP_COMMANDS = new Set(["env", "printenv"]);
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

// `command -v` / `-V` only looks names up and runs nothing, so it stays a
// segment of its own (matched by the `command -v *` rule) instead of being
// unwrapped into the names it looks up.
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
const SHELL_HARD_SEGMENT_BOUNDARY_TOKENS = new Set([";", "&&", "||", "|", "|&", "&", ";;", ";&", ";;&"]);
const SHELL_COMMAND_POSITION_BOUNDARY_TOKENS = new Set(["(", "{", "then", "do", "else", "elif", "fi", "done", "esac"]);
const SHELL_CLOSING_SEGMENT_BOUNDARY_TOKENS = new Set([")", "}"]);
const ARITHMETIC_COMMAND_POSITION_TOKENS = new Set([";", "&&", "||", "|", "&", "{", "then", "do", "else", "elif", "if", "while", "until", "!"]);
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
  return analyzeShellCommand(command, 0, "top-level", { nextSegmentId: 0 }, onInspect).classification;
}

export function commandRuleMatchCandidates(command: string): readonly string[] {
  return uniqueStrings([command.trim(), ...extractExecutableCommandSegments(command).flatMap((segment) => segment.matchCandidates)]).filter(Boolean);
}

export function commandSegmentRuleMatchCandidates(command: string): readonly string[] {
  const segments = extractExecutableCommandSegments(command);
  const [segment] = segments;
  if (!segment || segments.length !== 1 || segment.originalText !== command.trim()) return [command.trim()];
  return segment.allowCandidates;
}

/** Only remove actual eligible output redirects, and only from a single unit. */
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

export function nativeExecutableCandidate(segment: ExecutableCommandSegment): string | undefined {
  return segment.directExecutable && (segment.sourceKind === "top-level" || segment.sourceKind === "pipeline") ? segment.argv[0] : undefined;
}

export function detectLocalScriptExecutions(command: string, nativeExecutables: readonly string[] = []): readonly LocalScriptExecution[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    const execution = localScriptExecutionFromSegment(segment);
    if (!execution) return [];
    // Native metadata applies to this occurrence, not every use of its spelling.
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
  readonly bodies: NonNullable<PreparedHeredocs["bodies"]>;
  readonly hasDocuments: boolean;
  readonly projectionText: string;
  readonly unresolvedTail?: true;
}

function parseShell(command: string, tail: readonly ShellWord[] = []): ParsedShell | { readonly error: string } {
  const documents: HeredocInput[] = [];
  const prepared = prepareShellHeredocs(command, (doc) => documents.push(doc));
  if (prepared.error) return { error: prepared.error };
  const bodies = prepared.bodies ?? [];
  const lexed = lexShellCommand(command, { bodies, inputs: documents });
  if ("error" in lexed) return lexed;
  if (hasIncompleteConnector(lexed.tokens)) return { error: "Incomplete shell command list or pipeline." };
  const definitions = stripFunctionDefinitionHeaders(lexed.tokens);
  const lexical = segmentsWithFunctionCallsExpanded(definitions);
  const { projectionText, units, unresolvedTail } = appendInvocationWords(command, lexical, tail);
  const segments: ProjectedSegment[] = [];
  for (const unit of units) {
    const projected = projectSegment(projectionText, unit, prepared.ranges ?? []);
    if ("error" in projected) return projected;
    segments.push(projected);
  }
  return { segments, definitions, documents, bodies, hasDocuments: documents.length > 0, projectionText, unresolvedTail };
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

/** Resolve proven outer-shell scalars before any preceding command can change them. */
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
}

const MAX_SHELL_INSPECTION_DEPTH = 5;
const INSPECTION_LIMIT_REASON = "GuardMe could not inspect all nested shell work within its inspection limit.";
const UNKNOWN_CHILD_REASON = "GuardMe could not safely resolve a child command's arguments or destinations.";
const RUNTIME_CHILD_REVIEW = "GuardMe requires one-call approval for child arguments or destinations supplied at runtime.";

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
    // Use the same lexical inventory to distinguish pending work from empty structure.
    const pending = "error" in parsed || parsed.unresolvedTail || parsed.segments.some(hasPendingInvocation) ||
      extractExecutableShellSubcommands(command, parsed.bodies).length > 0;
    return { classification: pending ? inspectionError(command, "limit", INSPECTION_LIMIT_REASON) : noExecutableClassification(command), segments: [] };
  }
  if ("error" in parsed) return { classification: inspectionError(command, "syntax", parsed.error), segments: [] };
  const classes: SegmentClassification[] = [];
  const segments: ExecutableCommandSegment[] = [];
  const checkedSubstitutions = new Map<number, number>();
  for (const subcommand of extractExecutableShellSubcommands(command, parsed.bodies)) {
    const nested = analyzeShellCommand(subcommand.command, depth + 1, sourceKindForSubcommand(subcommand), walk, onInspect);
    classes.push(withPriority(rebaseNestedClassification(command, subcommand, nested.classification)));
    segments.push(...nested.segments);
    checkedSubstitutions.set(subcommand.start, subcommand.end);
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

function inspectLexicalUnits(parsed: ParsedShell, inspection: InvocationInspection, split: SplitInvocationInput | undefined): {
  readonly classes: readonly SegmentClassification[]; readonly segments: readonly ExecutableCommandSegment[];
} {
  const classes: SegmentClassification[] = [];
  const segments: ExecutableCommandSegment[] = [];
  for (const unit of parsed.segments) {
    if (!hasPendingInvocation(unit)) continue;
    const redirects = checkedProcessRedirects(unit.invocation, inspection.checkedSubstitutions);
    const checkedUnit = redirects === unit.invocation.redirects ? unit : { ...unit, invocation: { ...unit.invocation, redirects } };
    const inherit = split && parsed.segments.length === 1 && checkedUnit.invocation.redirects.length === 0;
    const child = inherit ? withInheritedStdin(checkedUnit, split.redirects, split.piped) : checkedUnit;
    const local = analyzeInvocation(parsed.projectionText, child, { ...inspection, documents: inherit ? split.documents : parsed.documents,
      ...(split?.words.length && !parsed.unresolvedTail ? { forwarded: true } : {}) });
    classes.push(withPriority(local.classification));
    segments.push(...local.segments);
  }
  return { classes, segments };
}

function hasPendingInvocation(unit: ProjectedSegment): boolean {
  return unit.argv.length > 0 || unit.invocation.redirects.length > 0 || unit.innerCommand !== undefined || unit.selectionError !== undefined;
}

function checkedProcessRedirects(invocation: InvocationWords, checked: ReadonlyMap<number, number>): InvocationWords["redirects"] {
  const uninspected = ({ target }: InvocationWords["redirects"][number]) => target.processSubstitution && checked.get(target.start) !== target.end;
  if (!invocation.redirects.some(uninspected)) return invocation.redirects;
  // Without a matching inspected source span, a dynamic redirect still fails closed as an unresolved filename.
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
    splitsCommand: nested?.splitHasExecutable === true && unit.innerCommand?.dynamic === false,
    unresolvedWrapper: wrappers.unresolved ? wrappers.name : undefined,
    checkedSubstitutions: inspection.forwarded ? undefined : inspection.checkedSubstitutions });
  const carrierKind = unit.piped && sourceKind === "top-level" ? "pipeline" : sourceKind;
  // Keep the trap owner for rule matching; only a proven shell builtin can rely on its checked callback.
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
  if (wrappers.children.length) return false; // The same append is checked by the forwarded child.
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
  // A package runner's forwarded interpreter is inspected by that child, not by both owners.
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
  // Reuse the already selected words (including their original spans), not a parse of their rendering.
  const forwardsStdin = STDIN_FORWARDING_WRAPPERS.has(basename(caller.argv[0] ?? "").toLowerCase());
  const unit = projectSegment(command, { tokens: words, piped: false }, []);
  if ("error" in unit) return { classification: inspectionError(caller.originalText, "syntax", unit.error), segments: [] };
  const childUnit = forwardsStdin ? withInheritedStdin(unit, caller.stdinRedirects ?? caller.invocation.redirects, caller.piped) : unit;
  return analyzeInvocation(command, { ...childUnit, originalText: sourceSpelling(command, words) }, { ...inspection, forwarded: true, runtimeArguments });
}

function withInheritedStdin(unit: ProjectedSegment, stdinRedirects: readonly Redirect[], piped: boolean): ProjectedSegment {
  const binding = stdinBinding(stdinRedirects).kind;
  const stdin = binding === "document" || binding === "file" ? "data" : binding;
  // The receiving interpreter checks its startup prefix, but the original owner keeps the redirects.
  const inheritedLiteralStdin = binding === "document" || binding === "here-string";
  return { ...unit, piped: unit.piped || piped, invocation: { ...unit.invocation, stdin }, stdinRedirects, inheritedLiteralStdin };
}

function inspectNestedProgram(unit: ProjectedSegment, source: SelectedInspection, inspection: InvocationInspection, carrierId: number, trap: string | undefined): ShellAnalysis | undefined {
  const { depth, onInspect, walk } = inspection;
  const shellPart = selectedShellPart(source);
  // Code that contains only a scalar placeholder has no literal command to classify.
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
  return { ...noExecutableClassification(command), kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, reason, inspectionError: kind };
}

const SHELL_FUNCTION_NAME = /^[A-Za-z_][A-Za-z0-9_-]*$/u;

// Positional parameters a call's arguments replace, and the forms GuardMe
// cannot map from the call (`$#`, `${@:2}`, `${1:-x}`) or that change the
// mapping (shift, set, getopts); a body with those keeps today's path.
const FUNCTION_POSITIONAL = /\$(?:\{([1-9])\}|([1-9]))/gu;
const FUNCTION_UNMAPPED_POSITIONAL = /\$(?:#|\{[#@*]|\{[1-9][^}])/u;
const FUNCTION_POSITIONAL_CHANGERS: ReadonlySet<string> = new Set(["set", "getopts"]);
// A `shift` in a branch or loop drops a number of arguments the call cannot tell.
const FUNCTION_BRANCH_WORDS: ReadonlySet<string> = new Set(["if", "case", "for", "while", "until", "select", "&&", "||"]);

interface ShellFunctionDefinitions {
  readonly tokens: readonly ShellLexeme[];
  readonly names: ReadonlySet<string>;
  readonly bodies: ReadonlyMap<string, readonly ShellLexeme[]>;
}

interface FunctionBodyRange {
  readonly name: string;
  readonly start: number;
  readonly end: number;
}

function stripFunctionDefinitionHeaders(tokens: readonly ShellLexeme[]): ShellFunctionDefinitions {
  const kept: ShellLexeme[] = [];
  const names = new Set<string>();
  const ranges: FunctionBodyRange[] = [];
  const redefined = new Set<string>();
  for (let index = 0; index < tokens.length;) {
    const token = tokens[index];
    const header = functionHeader(tokens, index);
    if (!header) {
      if (token) kept.push(token);
      index += 1;
      continue;
    }
    if (names.has(header.name)) redefined.add(header.name);
    names.add(header.name);
    index += header.length;
    const end = compoundCommandEnd(tokens, index);
    if (end !== undefined && !tokens.slice(index, end).some((_token, offset) => functionHeader(tokens, index + offset))) {
      ranges.push({ name: header.name, start: kept.length, end: kept.length + end - index });
    }
  }
  const outside = kept.filter((_token, position) => !containsFunctionPosition(ranges, position));
  const expandable = new Map(ranges.filter((range) => !redefined.has(range.name)).map((range) => [range.name, kept.slice(range.start + 1, range.end - 1)] as const));
  const calls = splitCommandSegments(outside);
  const bodies = new Map([...expandable].filter(([name, body]) => isExpandableFunctionBody(body) && calls.some((segment) => functionCallName(segment.tokens) === name)));
  const removed = ranges.filter((range) => bodies.has(range.name));
  return { tokens: kept.filter((_token, position) => !containsFunctionPosition(removed, position)), names, bodies };
}

function containsFunctionPosition(ranges: readonly FunctionBodyRange[], position: number): boolean {
  return ranges.some((range) => position >= range.start && position < range.end);
}

function functionHeader(tokens: readonly ShellLexeme[], index: number): { readonly name: string; readonly length: number } | undefined {
  const token = tokens[index]?.value ?? "";
  const next = tokens[index + 1]?.value ?? "";
  if (token === "function" && SHELL_FUNCTION_NAME.test(next)) {
    return { name: next, length: isSyntax(tokens[index + 2], "(") && isSyntax(tokens[index + 3], ")") ? 4 : 2 };
  }
  if (SHELL_FUNCTION_NAME.test(token) && isSyntax(tokens[index + 1], "(") && isSyntax(tokens[index + 2], ")")) {
    return { name: token, length: 3 };
  }
  return undefined;
}

function isSyntax(token: ShellLexeme | undefined, spelling: string): boolean {
  return token?.syntax === true && token.value === spelling;
}

function compoundCommandEnd(tokens: readonly ShellLexeme[], start: number): number | undefined {
  const open = tokens[start]?.value;
  if (!tokens[start]?.syntax || (open !== "{" && open !== "(")) return undefined;
  const close = open === "{" ? "}" : ")";
  let depth = 0;
  for (let index = start; index < tokens.length; index += 1) {
    if (isSyntax(tokens[index], open)) depth += 1;
    if (isSyntax(tokens[index], close)) depth -= 1;
    if (depth === 0) return index + 1;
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

function expandFunctionCall(segment: LexicalSegment, bodies: ReadonlyMap<string, readonly ShellLexeme[]>): readonly LexicalSegment[] | undefined {
  const name = functionCallName(segment.tokens);
  const body = name && bodies.get(name);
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
      expanded.push({ ...statement, expandedFunction: true, tokens: expandFunctionPositionals(statement.tokens, remaining) });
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

// Returns the command text a trap would run ("" when nothing runs), or
// undefined when the segment is not a trap or its argument is a bare word that
// is not a locally defined function; that case stays unclassified as before.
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
    segmentId, originalText, normalizedText, commandName, sourceKind,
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
  // The string API remains compatible for existing structural consumers.
  const legacy = lexShellCommand(heredocs.command, {});
  return "error" in legacy ? [] : wordValues(legacy.tokens);
}

export interface RuntimeFileInvocation {
  readonly source: { readonly kind: "find"; readonly root: string; readonly tests: readonly string[] } | { readonly kind: "git" };
  readonly piped: boolean;
  // One child per file (`-exec ... {} \;`, `xargs -n 1`) instead of one child for all files.
  readonly perFile: boolean;
  readonly child: readonly string[];
  readonly action: "read" | "list" | "delete";
}

/** Select only complete literal invocations whose filename producer we can snapshot. */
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
    // NUL-separated names need xargs -0, and xargs -0 needs NUL-separated names.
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

// Read-only children and the options they may carry: none takes a file or program argument.
const RUNTIME_READ_CHILDREN: ReadonlyMap<string, RegExp> = new Map([
  ["cat", /^-[nbsAE]+$/u],
  ["head", /^-(?:n?\d+|[nc])$|^\d+$/u],
  ["tail", /^-(?:n?\d+|[nc])$|^\d+$/u],
  ["wc", /^-[lwcm]+$/u],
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

// find tests that only select names; actions (-exec, -delete, -fprint, ...) never reach the producer.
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
  if (name !== "find" || !root || !/^[\w.][\w./-]*$/u.test(root) || root.split("/").includes("..")) return undefined;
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

function lexShellCommand(command: string, documents: { readonly bodies?: PreparedHeredocs["bodies"]; readonly inputs?: readonly HeredocInput[] }): { readonly tokens: readonly ShellLexeme[] } | { readonly error: string } {
  const state: ShellTokenizerState = { tokens: [], current: "", dynamic: false, ansiCQuote: false, index: 0 };
  const bodyEnds = new Map(documents.bodies?.map(({ start, end }) => [start, end]));
  const headers = new Map(documents.inputs?.map((doc) => [doc.start, doc]));
  while (state.index < command.length && !state.error) {
    const afterBody = bodyEnds.get(state.index);
    if (afterBody !== undefined) {
      state.index = afterBody;
      continue;
    }
    const document = headers.get(state.index);
    if (document) {
      pushShellTokenizerCurrent(state);
      readDocumentTokens(command, state, document);
      continue;
    }
    advanceShellTokenizer(command, state);
  }
  if (state.error || state.quote) return { error: state.error ?? "Unterminated shell quote." };
  pushShellTokenizerCurrent(state);
  return { tokens: state.tokens };
}

function readDocumentTokens(command: string, state: ShellTokenizerState, input: HeredocInput): void {
  const operator = readRedirectOperator(command, input.start);
  if (!operator || "error" in operator) {
    state.error = "Invalid heredoc operator.";
    return;
  }
  state.tokens.push({ value: operator.token, role: "redirect", start: input.start, end: operator.nextIndex, dynamic: false });
  state.tokens.push({ value: input.marker, role: "word", start: input.markerStart, end: input.end, dynamic: false });
  state.index = input.end;
}

function advanceShellTokenizer(command: string, state: ShellTokenizerState): void {
  const character = command[state.index] ?? "";
  if (consumeAnsiCShellEscape(command, state, character) || consumeShellEscapeStart(command, state, character) || consumeShellQuoteBoundary(state, character)) return;
  if (!state.quote && consumeShellBoundary(command, state, character)) return;
  if (consumeAnsiCQuotePrefix(command, state, character) || consumeUnquotedSubstitution(command, state, character) || consumeArithmeticCommand(command, state, character)) return;
  if (!state.quote && consumeShellOperatorToken(command, state, character)) return;

  state.start ??= state.index;
  if (shellCharacterMayExpand(state, character)) {
    state.dynamic = true;
    state.otherExpansion = true;
    if (!isQuotedScalarExpansion(command, state)) state.uncertainWordBoundary = true;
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
  if (next && isShellLineSeparator(next)) {
    state.index += next === "\r" && command[state.index + 2] === "\n" ? 3 : 2;
    return true;
  }
  if (next === undefined) {
    state.error = "Incomplete shell escape.";
    return true;
  }
  state.start ??= state.index;
  state.quotedWord = true;
  state.current += state.quote === '"' && !'\\$\x60"'.includes(next) ? `\\${next}` : next;
  state.index += 2;
  return true;
}

function consumeShellQuoteBoundary(state: ShellTokenizerState, character: string): boolean {
  if (!isShellQuote(character)) return false;
  if (state.quote && state.quote !== character) return false;
  state.start ??= state.index;
  state.quotedWord = true;
  state.quote = state.quote ? undefined : character;
  state.ansiCQuote = false;
  state.index += 1;
  return true;
}

function consumeShellBoundary(command: string, state: ShellTokenizerState, character: string): boolean {
  if (character === "#" && state.start === undefined) {
    while (state.index < command.length && !isShellLineSeparator(command[state.index] ?? "")) state.index += 1;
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

function consumeAnsiCQuotePrefix(command: string, state: ShellTokenizerState, character: string): boolean {
  const quote = command[state.index + 1];
  if (state.quote || character !== "$" || !isShellQuote(quote)) return false;
  state.start ??= state.index;
  state.quotedWord = true;
  state.quote = quote;
  state.ansiCQuote = quote === "'";
  // Locale translation can change the bytes in the double-quoted form.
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

// Quoted scalar expansions produce exactly one argument, even when empty.
// Positional lists and braced forms not proven scalar are intentionally uncertain.
const SCALAR_PROGRAM_PLACEHOLDER = /^\$(?:[a-zA-Z_]\w*|\{[a-zA-Z_]\w*\}|\d|[?#*!$-])$/u;
const BRACED_SCALAR_PARAMETER = /^\$\{(?:[A-Za-z_]\w*|\d+|[?#*!$-])\}/u;

function isQuotedScalarExpansion(command: string, state: ShellTokenizerState): boolean {
  if (state.quote !== '"') return false;
  const next = command[state.index + 1];
  if (next === "@") return false;
  return next !== "{" || BRACED_SCALAR_PARAMETER.test(command.slice(state.index));
}

// Keep a substitution in its lexical word; only double quotes prove its argv boundary.
function consumeUnquotedSubstitution(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote === "'") return false;
  const next = command[state.index + 1];
  let endIndex: number | undefined;
  if (character === "$" && next === "(") {
    const arithmetic = command[state.index + 2] === "(";
    const parsed = readBalancedParenthesizedSubcommand(command, state.index + 2 + Number(arithmetic));
    if (parsed && (!arithmetic || command[parsed.endIndex + 1] === ")")) endIndex = parsed.endIndex + Number(arithmetic);
  } else if (character === "`") {
    endIndex = readBacktickSubcommand(command, state.index + 1)?.endIndex;
  } else if (!state.quote && (character === "<" || character === ">") && next === "(") {
    endIndex = readBalancedParenthesizedSubcommand(command, state.index + 2)?.endIndex;
  } else {
    return false;
  }
  if (endIndex === undefined) {
    state.error = "Unterminated shell substitution.";
    return true;
  }
  if (state.start === undefined && (character === "<" || character === ">")) state.processSubstitutionEnd = endIndex + 1;
  state.start ??= state.index;
  state.dynamic = true;
  if (command.startsWith("$((", state.index)) {
    state.otherExpansion = true;
  } else {
    state.substitutionSpans ??= [];
    state.substitutionSpans.push({ start: state.index, end: endIndex + 1 });
  }
  if (state.quote !== '"') state.uncertainWordBoundary = true;
  state.current += command.slice(state.index, endIndex + 1);
  state.index = endIndex + 1;
  return true;
}

function consumeArithmeticCommand(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote || state.start !== undefined || character !== "(" || command[state.index + 1] !== "(") return false;
  const previous = state.tokens.at(-1);
  if (previous && !(previous.syntax && (previous.value === "for" || ARITHMETIC_COMMAND_POSITION_TOKENS.has(previous.value)))) return false;
  const parsed = readBalancedParenthesizedSubcommand(command, state.index + 2);
  if (!parsed || command[parsed.endIndex + 1] !== ")") return false;
  if (previous?.value === "for") state.tokens.pop();
  const start = previous?.value === "for" ? previous.start : state.index;
  const end = parsed.endIndex + 2;
  state.tokens.push({ value: ":", role: "word", start, end: state.index, dynamic: false, arithmeticCarrier: true });
  state.tokens.push({ value: command.slice(state.index, end), role: "word", start: state.index, end, dynamic: true });
  state.index = end;
  return true;
}

function consumeShellOperatorToken(command: string, state: ShellTokenizerState, character: string): boolean {
  const start = state.index;
  if (character === "<" || character === ">" || (character === "&" && command[start + 1] === ">")) {
    consumeShellRedirect(command, state);
    return true;
  }
  if (!";&|()".includes(character)) return false;
  pushShellTokenizerCurrent(state);
  const operator = readShellOperatorToken(command, start);
  state.tokens.push({ value: operator, role: "word", start, end: start + operator.length, dynamic: false, syntax: true });
  state.index += operator.length;
  return true;
}

const FD_LIKE_WORD = /^(?:[0-9]+|\{[a-zA-Z_]\w*\})$/u;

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
  state.tokens.push({
    value, role: "word", start: state.start, end: state.index, dynamic,
    ...(syntax ? { syntax: true } : {}),
    ...(dynamic && !state.otherExpansion && state.substitutionSpans ? { substitutionSpans: state.substitutionSpans } : {}),
    ...(state.processSubstitutionEnd === state.index ? { processSubstitution: true } : {}),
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
  readonly checkedSubstitutions?: ReadonlyMap<number, number>;
  readonly pendingArguments: boolean;
  readonly runtimeArguments?: RuntimeArguments;
  readonly splitsCommand: boolean;
  readonly unresolvedWrapper?: string;
}

function classifyInvocation(command: string, unit: ProjectedSegment, effects: InvocationEffects): InvocationClassification {
  const { source, startupReview, segmentId, child, runtimeArguments } = effects;
  const rawCommand = unit.originalText;
  const copyDestination = runtimeArguments === "append-one" && unit.argv[0] === "cp" && unit.argv[1] === "--" &&
    unit.argv.length === 3 && !unit.effectiveWords[2]?.dynamic;
  const context = createSegmentClassificationContext(rawCommand, unit.effectiveWords, source, copyDestination);
  const carrier = hasExecutableSegmentContext(context) ? classifyInvocationCarrier(context, effects.splitsCommand) : noExecutableClassification(rawCommand);
  const redirects = redirectClassification(unit, hasExecutableSegmentContext(context));
  const uncertainWords = child ? uncertainArguments(command, unit, source, carrier.pathAccesses, effects.checkedSubstitutions) : [];
  const { kinds, blocksInspection } = unresolvedChildInputs(carrier, child ? redirects : undefined, effects, uncertainWords, copyDestination);
  const known = child ? knownChildOperandEffects(carrier, unit.effectiveWords, uncertainWords) : carrier;
  const owned = ownPathEffects(withFindReadScope(known, carrier, uncertainWords), segmentId, 0);
  const classified = redirects ? aggregateClassifications(rawCommand, [withPriority(owned), withPriority(ownPathEffects(redirects, segmentId, owned.pathAccesses.length))]) : owned;
  const runtimeOperands = (runtimeArguments !== undefined && runtimeArguments !== "unresolved") || uncertainWords.some(({ runtimeOperand }) => runtimeOperand !== undefined);
  const uncheckedRuntimeOperands = runtimeOperands && !runtimeOperandsAreOnlyData(unit, runtimeArguments);
  const withInputs = kinds.length ? { ...classified, unresolvedChildren: kinds.map((kind) => ({ segmentId, kind })),
    ...(uncheckedRuntimeOperands ? { uncheckedRuntimeOperands: true as const } : {}) } : classified;
  const denial = childSourceDenial(withInputs, blocksInspection, effects);
  if (denial) return { classification: withPriority(denial) };
  const reviewReason = startupReview ?? (kinds.length ? RUNTIME_CHILD_REVIEW : undefined);
  const review = invocationReview(source, reviewReason, classified.hardDenied);
  const redirectOnlyDanger = redirects?.dangerous && !carrier.dangerous && !carrier.requiresUserDecision && !classified.hardDenied;
  return {
    classification: withPriority(review ? { ...withInputs, review } : withInputs),
    ...(redirectOnlyDanger ? { redirectOnlyDanger: true } : {}),
  };
}

function runtimeOperandsAreOnlyData(unit: ProjectedSegment, runtimeArguments: RuntimeArguments | undefined): boolean {
  if (!unit.directExecutable) return false;
  if (unit.argv[0] === "echo") return true;
  // In this fixed grep form, -e consumes exactly one pattern regardless of its
  // bytes. -- ends option parsing, and an absolute literal file keeps the same
  // identity even for wrappers that change working directory.
  const [name, list, patternFlag, , terminator, path] = unit.argv;
  if (runtimeArguments === "append" || runtimeArguments === "append-one" || unit.argv.length !== 6) return false;
  if (name !== "grep" || list !== "-l" || patternFlag !== "-e" || terminator !== "--" || !path || !isAbsolute(path)) return false;
  return unit.effectiveWords.every((word: ProgramWord, index) => index === 3 ? word.runtimeOperand !== undefined : !word.dynamic);
}

function childSourceDenial(classified: CommandClassification, blocksInspection: boolean, effects: InvocationEffects): CommandClassification | undefined {
  const { source, unresolvedWrapper } = effects;
  if (source.kind !== "error" && !blocksInspection) return undefined;
  let reason = source.kind === "error" ? source.reason : UNKNOWN_CHILD_REASON;
  if (source.kind !== "error" && unresolvedWrapper) reason = `Command wrapper '${unresolvedWrapper}': ${reason}`;
  if (source.kind !== "error" && classified.dangerous && !classified.hardDenied) {
    reason = `${reason} Visible command: ${classified.reason}`;
  }
  return {
    ...classified, kind: "hard-denied", risk: "hard-denied", hardDenied: true, dangerous: true, requiresUserDecision: false,
    reason: classified.hardDenied ? classified.reason : reason, inspectionError: "source",
  };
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
  paths: readonly UnownedPathEffect[], checked: ReadonlyMap<number, number> | undefined): readonly ProgramWord[] {
  // An arithmetic carrier's synthetic operand is not an argument passed to an executable.
  if (unit.tokens.some(({ arithmeticCarrier }) => arithmeticCarrier)) return [];
  const name = basename(unit.argv[0] ?? "").toLowerCase();
  const templateCarrier = name === "find" || name === "xargs";
  const reviewed = reviewedProgramWords(unit, source);
  return unit.effectiveWords.filter((word: ShellLexeme) => isUncertainChildWord(word) &&
    !(templateCarrier && isLiteralRuntimeTemplate(command, word)) &&
    !reviewed.some(({ start, end }) => start === word.start && end === word.end) &&
    !isInspectedSubstitutionArgument(word, paths, checked));
}

function reviewedProgramWords(unit: ProjectedSegment, source: SelectedInspection): readonly ShellWord[] {
  // Code bound to a known option position retains its existing one-call review.
  if (!("parts" in source) || !source.reviewReason) return [];
  const program = unit.programSource;
  if (program.kind === "shell") return [program.word];
  if (program.kind === "inline") return program.words;
  const runner = unit.runnerInterpreter?.source;
  return runner?.kind === "inline" ? runner.words : [];
}

function isInspectedSubstitutionArgument(word: ShellLexeme, paths: readonly UnownedPathEffect[], checked: ReadonlyMap<number, number> | undefined): boolean {
  if (!checked || !word.substitutionSpans?.every(({ start, end }) => checked.get(start) === end)) return false;
  // Walking substituted commands does not establish a literal pathname for their output.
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
  // Record the known read/list scope of find matches alongside literal operands.
  // Do not invent a matched filename or a mutation target.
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
  return wrapper ?? classifyPostWrapperSegment(context) ?? genericShellClassification(context);
}

function createSegmentClassificationContext(rawCommand: string, words: readonly ShellWord[], source: SelectedInspection, runtimeCopyDestination: boolean): SegmentClassificationContext {
  const [executable, ...argumentWords] = words;
  const commandName = executable?.value ? basename(executable.value).toLowerCase() : undefined;
  const args = wordValues(argumentWords);
  const operands = invocationPathOperands(commandName, args, argumentWords);
  const targetPaths = operands.map(({ rawPath }) => rawPath);
  const credentialAccess = targetPaths.some(isCredentialLikePath);
  const inspectedCode = "parts" in source && !source.shell ? source.parts.map(({ text }) => text) : [];
  const literals = credentialScanArgs(commandName, args, isGrepCommand(commandName));
  return {
    rawCommand, commandName, args, operands, targetPaths, inputRedirectionTargets: [], credentialAccess, inspectedCode, runtimeCopyDestination,
    credentialLiteralAccess: !credentialAccess && (literals.some(containsCredentialLikeLiteral) || inspectedCode.some(containsCredentialLikeLiteral)),
    cloudCliLiteralAccess: inspectedCode.some(runsCloudCliLiteral),
    envDumpLiteralAccess: inspectedCode.some(containsEnvDumpLiteral),
  };
}

/** Redirect effects are independent of the command's ordinary operand classification. */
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
    // The substitution supplies a shell-managed descriptor, not a pathname from argv.
    // Its command is inspected separately as a process-substitution segment.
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
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: DYNAMIC_EXECUTABLE_REASON,
      matchedPatterns: [context.commandName],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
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
  if (ENVIRONMENT_DUMP_COMMANDS.has(context.commandName)) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "read",
      risk: "hard-denied",
      reason: `'${context.commandName}' prints process environment variables, which may contain secrets.`,
      matchedPatterns: [context.commandName],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
      credentialAccess: true,
    });
  }
  if (context.envDumpLiteralAccess) {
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
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "read",
      risk: "hard-denied",
      reason: `Credential-like file reference detected in shell command${credentialOperandLabel(credentialScanArgs(context.commandName, context.args, isGrepCommand(context.commandName)).find(containsCredentialLikeLiteral))}.`,
      matchedPatterns: ["credential-literal"],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
      credentialAccess: true,
    });
  }
  return undefined;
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
  // rsync without --delete (handled above) copies like cp: sources are read, the last operand is written.
  if (COPY_COMMANDS.has(context.commandName) || context.commandName === "rsync") {
    return copyClassification(context);
  }
  if (ARCHIVE_COMMANDS.has(context.commandName)) {
    return filesystemMutationClassification(context, "write", `${context.commandName} archives or extracts file operands.`, [context.commandName]);
  }
  if (WRITE_COMMANDS.has(context.commandName)) {
    return filesystemMutationClassification(context, "write", `${context.commandName} writes filesystem paths.`, [context.commandName]);
  }
  if (METADATA_EDIT_COMMANDS.has(context.commandName)) {
    return filesystemMutationClassification(context, "edit", `${context.commandName} mutates filesystem metadata.`, [context.commandName]);
  }
  if (context.commandName === "sed" && context.args.some((arg) => arg === "-i" || arg.startsWith("-i"))) {
    return segmentClassification(context, {
      kind: "edit",
      primaryAction: "edit",
      risk: mutationRisk(context.targetPaths),
      reason: "In-place sed edit detected.",
      matchedPatterns: ["sed -i"],
      hardDenied: false,
      dangerous: isOutsideishMutation(context.targetPaths),
      requiresUserDecision: isOutsideishMutation(context.targetPaths),
    });
  }
  if (context.commandName === "tee") {
    return filesystemMutationClassification(context, "write", "tee writes to file operands.", ["tee"]);
  }
  return undefined;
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
  return segmentClassification(context, {
    kind: primaryAction,
    primaryAction,
    risk: mutationRisk(context.targetPaths),
    reason: `${actionLabel} command detected.`,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous: isOutsideishMutation(context.targetPaths),
    requiresUserDecision: isOutsideishMutation(context.targetPaths),
  });
}

// `cp a b dest` reads a and b and writes only dest, so a source outside the
// project is a system read, not an outside write. `-t DIR` moves the
// destination to the front; that form keeps the conservative all-write view.
function copyClassification(context: ExecutableSegmentClassificationContext): UnownedClassification {
  const reason = `${context.commandName} copies file operands.`;
  const { operands, runtimeCopyDestination } = context;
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
  const firstWord = words[0];
  if (command === undefined || !firstWord) return;
  const spelling = sourceSpelling(command, words);
  candidates.push(spelling);
  if (bare !== executable) candidates.push(`${quoteCommandToken(bare)}${spelling.slice(firstWord.end - firstWord.start)}`);
}

function renderedInvocation(unit: ProjectedSegment, sourceKind: CommandSegmentSourceKind): string {
  const arithmeticIndex = unit.tokens.findIndex((token) => token.arithmeticCarrier);
  const tokens = unit.tokens.slice(Math.max(0, arithmeticIndex));
  // Keep the legacy find display spelling. argv and deny candidates still retain placeholders.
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
  // Existing rules can match these derived statements, but not as submitted exact commands.
  if (unit.expandedFunction || unit.tokens.some((token) => token.arithmeticCarrier)) return unit.hasDocument ? undefined : normalizedText;
  const literalSpelling = literalWildcardSpelling(command, unit);
  if (literalSpelling || unit.hasDocument || unit.invocation.redirects.length) return literalSpelling;
  const [effective] = unit.effectiveWords;
  if (!effective?.dynamic) return undefined;
  const { words } = unit.invocation;
  const submitted = words[skipLeadingEnvAssignments(wordValues(words), 0)];
  if (!submitted || effective.start !== submitted.start) return undefined;
  if (effective.value === submitted.value) return undefined;
  const spelling = command.slice(submitted.start, submitted.end);
  if (spelling !== `"${submitted.value}"`) return undefined;
  // The legacy quoted lookup has a known command name, but is not exact grant material.
  return effective.value + command.slice(submitted.end, unit.tokens.at(-1)?.end);
}

/** Compatibility spellings never become exact grants or change the submitted argument bytes. */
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
  // Match a wildcard command family without omitting or reordering the checked redirect effects.
  return ` ${sourceSpelling(command, prefix, true)}`;
}

// Ordinary application labels, not startup settings for the supported interpreters.
// An unrecognized name is not evidence that the interpreter or its dependencies ignore it.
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
  // Retain every document byte for restrictions and wildcard-only grants; never use this spelling for exact grants.
  return unit.originalText.slice(executable.start - unit.originalStart);
}

function isLiteralHomePath(value: string): boolean {
  return value === "~" || (value.startsWith("~/") && !/[$\x60*?[\]{}]/u.test(value));
}

function isLiteralHomeExecutable(command: string, executable: ShellWord): boolean {
  if (!command.startsWith("~/", executable.start)) return false;
  if (isLiteralHomePath(executable.value)) return true;
  // Punctuation in a quoted/escaped directory can be literal even when the decoded spelling looks dynamic.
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
  // A descriptor effect that could observe or change stdin is not output-only.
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

/** Collapse horizontal gaps between lexemes without changing quoted words or program bytes. */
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

// Analysis text is tokenized again (including shell -c bodies). Keep actual
// line breaks rather than turning them into the two JSON characters `\n`.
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
  const { priority: _priority, review: _review, ...base } = selected;
  const pathAccesses = aggregatePathAccesses(classifications);
  const targetPaths = uniqueStrings(classifications.flatMap((item) => item.targetPaths));
  const actions = uniquePolicyActions([base.primaryAction, ...classifications.flatMap((item) => item.actions)]);
  const matchedPatterns = uniqueStrings([...base.matchedPatterns, ...classifications.flatMap((item) => item.matchedPatterns)]);
  const error = classifications.find((item) => item.inspectionError === "limit") ?? classifications.find((item) => item.inspectionError);
  const hardDenied = Boolean(error) || classifications.some((item) => item.hardDenied);
  const review = hardDenied ? undefined : (classifications.find((item) => item.review?.checksVisibleCode) ?? classifications.find((item) => item.review))?.review;
  const indirectFileReview = classifications.find((item) => item.indirectFileReview)?.indirectFileReview;
  const unresolvedChildren = classifications.flatMap((item) => item.unresolvedChildren ?? []);
  return {
    ...base,
    ...(indirectFileReview ? { indirectFileReview } : {}),
    ...(review ? { review } : {}),
    ...(error?.inspectionError ? { inspectionError: error.inspectionError } : {}),
    ...(unresolvedChildren.length ? { unresolvedChildren } : {}),
    ...(classifications.some(({ uncheckedRuntimeOperands }) => uncheckedRuntimeOperands) ? { uncheckedRuntimeOperands: true as const } : {}),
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
  for (const token of tokens) {
    const boundary = token.syntax && isShellSegmentBoundaryToken(token.value, current.length === 0);
    if (!boundary) {
      current.push(token);
      continue;
    }
    if (current.length) {
      segments.push({ tokens: current, piped });
      current = [];
      piped = false;
    }
    if (SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(token.value)) piped = token.value === "|" || token.value === "|&";
  }
  if (current.length) segments.push({ tokens: current, piped });
  return segments;
}

function extractExecutableShellSubcommands(command: string, bodies: NonNullable<PreparedHeredocs["bodies"]>): readonly ShellSubcommand[] {
  const state: ShellSubcommandScanState = { subcommands: [], escaped: false, index: 0 };
  const bodyEnds = new Map(bodies.map(({ start, end }) => [start, end]));
  while (state.index < command.length) {
    const afterBody = bodyEnds.get(state.index);
    if (afterBody === undefined) advanceShellSubcommandScanner(command, state);
    else state.index = afterBody;
  }
  return state.subcommands;
}

function advanceShellSubcommandScanner(command: string, state: ShellSubcommandScanState): void {
  const character = command[state.index] ?? "";
  if (consumeSubcommandEscapedCharacter(state)) {
    return;
  }
  if (consumeSubcommandEscapeStart(state, character)) {
    return;
  }
  if (consumeBacktickSubcommand(command, state, character)) {
    return;
  }
  if (consumeSubcommandQuoteBoundary(state, character)) {
    return;
  }
  if (state.quote === "'") {
    state.index += 1;
    return;
  }
  if (consumeCommandSubstitution(command, state, character)) {
    return;
  }
  if (consumeProcessSubstitution(command, state, character)) {
    return;
  }
  state.index += 1;
}

function consumeSubcommandEscapedCharacter(state: ShellSubcommandScanState): boolean {
  if (!state.escaped) {
    return false;
  }
  state.escaped = false;
  state.index += 1;
  return true;
}

function consumeSubcommandEscapeStart(state: ShellSubcommandScanState, character: string): boolean {
  if (character !== "\\" || state.quote === "'") {
    return false;
  }
  state.escaped = true;
  state.index += 1;
  return true;
}

function consumeBacktickSubcommand(command: string, state: ShellSubcommandScanState, character: string): boolean {
  if (state.quote === "'" || character !== "`") {
    return false;
  }
  const parsed = readBacktickSubcommand(command, state.index + 1);
  advanceSubcommandScanFromParsed(state, parsed, "backtick substitution");
  return true;
}

function consumeSubcommandQuoteBoundary(state: ShellSubcommandScanState, character: string): boolean {
  if (isShellQuote(character) && !state.quote) {
    state.quote = character;
    state.index += 1;
    return true;
  }
  if (character === state.quote) {
    state.quote = undefined;
    state.index += 1;
    return true;
  }
  return false;
}

function consumeCommandSubstitution(command: string, state: ShellSubcommandScanState, character: string): boolean {
  if (character !== "$" || command[state.index + 1] !== "(" || command[state.index + 2] === "(") {
    return false;
  }
  const parsed = readBalancedParenthesizedSubcommand(command, state.index + 2);
  advanceSubcommandScanFromParsed(state, parsed, "command substitution");
  return true;
}

function consumeProcessSubstitution(command: string, state: ShellSubcommandScanState, character: string): boolean {
  if (state.quote || (character !== "<" && character !== ">") || command[state.index + 1] !== "(") {
    return false;
  }
  const parsed = readBalancedParenthesizedSubcommand(command, state.index + 2);
  advanceSubcommandScanFromParsed(state, parsed, "process substitution");
  return true;
}

function advanceSubcommandScanFromParsed(
  state: ShellSubcommandScanState,
  parsed: { readonly command: string; readonly endIndex: number } | undefined,
  syntax: ShellSubcommand["syntax"],
): void {
  if (!parsed) {
    state.index += 1;
    return;
  }
  const end = parsed.endIndex + 1;
  if (parsed.command.trim() !== "") state.subcommands.push({ command: parsed.command, syntax, start: state.index, end });
  state.index = end;
}

function readBalancedParenthesizedSubcommand(
  command: string,
  startIndex: number,
): { readonly command: string; readonly endIndex: number } | undefined {
  const state: BalancedParenthesisScanState = { depth: 1, escaped: false, index: startIndex };
  while (state.index < command.length) {
    if (scanBalancedParenthesisCharacter(command, state)) {
      return { command: command.slice(startIndex, state.index), endIndex: state.index };
    }
    state.index += 1;
  }
  return undefined;
}

function scanBalancedParenthesisCharacter(command: string, state: BalancedParenthesisScanState): boolean {
  const character = command[state.index] ?? "";
  if (state.escaped) {
    state.escaped = false;
    return false;
  }
  if (character === "\\" && state.quote !== "'") {
    state.escaped = true;
    return false;
  }
  if (consumeBalancedParenthesisQuoteBoundary(state, character) || state.quote) {
    return false;
  }
  if (character === "(") {
    state.depth += 1;
    return false;
  }
  if (character !== ")") {
    return false;
  }
  state.depth -= 1;
  return state.depth === 0;
}

function consumeBalancedParenthesisQuoteBoundary(state: BalancedParenthesisScanState, character: string): boolean {
  if (isShellQuote(character) && !state.quote) {
    state.quote = character;
    return true;
  }
  if (character === state.quote) {
    state.quote = undefined;
    return true;
  }
  return false;
}

function readBacktickSubcommand(
  command: string,
  startIndex: number,
): { readonly command: string; readonly endIndex: number } | undefined {
  let escaped = false;

  for (let index = startIndex; index < command.length; index += 1) {
    const character = command[index];
    if (escaped) {
      escaped = false;
      continue;
    }
    if (character === "\\") {
      escaped = true;
      continue;
    }
    if (character === "`") {
      return { command: command.slice(startIndex, index), endIndex: index };
    }
  }

  return undefined;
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
    // `env` without a wrapped command prints the process environment.
    return { index };
  }
  return isPrefixWrapper(values, index) ? { nextIndex: skipPrefixWrapper(name, values, index + 1) } : { index };
}

function afterExecPrefix(words: readonly ShellWord[], values: readonly string[], index: number, uncertainPrefix: boolean): PrefixStep {
  const start = index + 1;
  const program = execProgramIndex(values.slice(start));
  const failure = { selectionError: "GuardMe could not safely select the program after exec options." };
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

// The generated Gradle and Maven wrappers only locate Java and start the build
// tool, which runs the project's build files exactly like `gradle *` and
// `mvn *` (allowed without inspection); their own boilerplate (symlink loops,
// JAVA_HOME probes) would otherwise block every Android and Java build. Only a
// project-relative wrapper qualifies; the segment still needs its allow rule.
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
  // The test runner already expands and inspects file patterns; an unknown variable does not identify a pattern.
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
    // Print is a switch when followed by another option; an adjacent non-option is its implicit eval operand.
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
  // Unlike an explicit eval operand, a print operand that expands into an option can change program selection.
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
    // Node's title is data, not a file or another executable source. A quoted scalar takes one slot.
    const knownWidth = value && (!value.dynamic || (arg === "--title" && value.singleWord));
    return knownWidth ? { nextIndex: index + 2 } : { source: uncertainProgram() };
  }
  if (arity === 0) return word.dynamic && !arg.includes("=") ? { source: uncertainProgram() } : { nextIndex: index + 1 };
  if (arg === "-" || !arg.startsWith("-")) return { source: interpreterPositional(word) };
  if (word.dynamic) return { source: uncertainProgram() };
  // Literal long options default to switches; explicit arities above take precedence.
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
  // Only the explicit nonempty, one-item batch establishes a single append.
  let maxArgs: string | undefined;
  let nonempty = false;
  for (let index = 0; index < options.length; index += 1) {
    const option = options[index] ?? "";
    if (option === "-r" || option === "--no-run-if-empty") nonempty = true;
    if (XARGS_OPTIONS_WITH_VALUES.has(option)) {
      const operand = options[index + 1] ?? "";
      if (option === XARGS_NUL_BATCH_OPTION && !/^\d+$/u.test(operand)) return "unresolved";
      if (option === "-n" || option === XARGS_NUL_BATCH_OPTION || option === "--max-args") maxArgs = operand;
      if (option === "-L" || option === "--max-lines") maxArgs = undefined;
      index += 1;
      continue;
    }
    if (option.startsWith("--max-args=")) maxArgs = option.slice("--max-args=".length);
    else if (/^-(?:0)?n\d+$/u.test(option)) maxArgs = option.slice(option.indexOf("n") + 1);
    else if (/^-(?:[Ll]|-max-lines=)/u.test(option)) maxArgs = undefined;
    if (option === "--" || XARGS_STDIN_FLAGS.has(option) || hasInlineLongOptionValue(option, XARGS_OPTIONS_WITH_VALUES) ||
      option.startsWith("--replace=") || option.startsWith("--eof=") || /^-[0rtpx]+$/u.test(option) || /^-[eil].*$/u.test(option) ||
      /^-[IEnLsPd].+/u.test(option) || /^-0n\d+$/u.test(option)) continue;
    return "unresolved";
  }
  if (replacement) return "replacement";
  return nonempty && maxArgs === "1" ? "append-one" : "append";
}

function isLiteralRuntimeTemplate(command: string, word: ProgramWord): boolean {
  if (word.runtimeOperand !== undefined) return false;
  if (!word.dynamic) return true;
  // The lexer conservatively marks braces dynamic. A raw empty brace pair in
  // a simple template is literal to the shell, but not to find or xargs.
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
    if (word.value === "--") return index + 1 < words.length ? { index: index + 1, direct } : undefined;
    if (!word.value.startsWith("-") || word.value === "-") return { index, direct };
    const option = watchOption(word.value);
    if (!option) return "unknown";
    if (option.exits) return undefined;
    direct ||= option.direct;
    if (option.takesValue) {
      const operand = words[++index];
      if (!operand || operand.dynamic) return "unknown";
    }
  }
  return undefined;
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
    // The optional differences operand can consume the rest of the group.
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
// util-linux unshare options that take a separate value; namespace flags (`--net`, `--user`, `-r`) take none.
const UNSHARE_OPTIONS_WITH_VALUES = new Set(["-S", "--setuid", "-G", "--setgid", "-R", "--root", "-w", "--wd", "--map-user", "--map-group", "--map-users", "--map-groups", "--propagation", "--setgroups", "--monotonic", "--boottime"]);
// Options that move the wrapped command to another root or directory (its relative paths would
// no longer mean project paths) or bind-mount a namespace onto a file (`--net=FILE`).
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
  for (let index = start; index < words.length; index += 1) {
    const option = words[index];
    if (!option || option.dynamic) return { children, unresolved: true };
    if (!FIND_EXEC_OPTIONS.has(option.value)) {
      const arity = findPredicateArity(option.value);
      if (arity === undefined || index + arity >= words.length) return { children, unresolved: true };
      if (words.slice(index + 1, index + arity + 1).some((word) => word.dynamic && !word.singleWord)) unresolved = true;
      index += arity;
      continue;
    }
    const args: ShellWord[] = [];
    index += 1;
    while (index < words.length) {
      const word = words[index];
      if (!word || isFindExecTerminator(word, args.at(-1))) break;
      args.push(markRuntimePlaceholder(command, word, "{}", { findRoots: word.value === "{}" ? findRoots : [] }));
      index += 1;
    }
    if (!args.length || args[0]?.value.includes("{}")) unresolved = true;
    else children.push({ words: args, ...(index >= words.length ? { runtimeArguments: "unresolved" } : {}) });
  }
  return { children, unresolved };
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

// util-linux script takes a shell string; BSD forwards words after the typescript file.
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
    // Count arguments are not paths; keep the original word for each filename.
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
      // A bare cd or cd - still requires a path check.
      const directories = operands.filter((arg) => !arg.startsWith("-"));
      return directories.length > 0 ? directories : ["~"];
    }
    case "sed":
      return sedPathOperands(operands);
    case "awk":
      return awkPathOperands(operands);
    case "dd":
      return ddPathOperands(operands);
    case "shasum":
      return checksumPathOperands(operands);
    case "curl": {
      const access = curlFileAccess(operands);
      return uniqueStrings([...access.reads, ...access.writes]);
    }
    default:
      return undefined;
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

// `>& file` writes the file like `> file`; `>&2`, `2>&1` and `>&2-` only duplicate or move a descriptor.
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

// Only file operators take paths: `-f x`, `a -nt b`. Comparison operands such
// as `"$result" -eq 1` or `"$a" = b` are strings or numbers; read as paths, an
// unresolved `$result` counted as an outside-project target and blocked the
// whole command around it.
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

// Names the argument that tripped the credential check so a blocked compound
// command shows which word failed; long values are cut to keep reasons short.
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

// Inline code reaches a CLI only by starting a process; without such a call
// "aws" is data (`search("aws lambda")`).
const INLINE_PROCESS_START = /child_process|exec|spawn|subprocess|\bsystem\b|popen|proc_open|passthru|`|%x|Bun\.\$|Deno\.Command|\bzx\b|\bopen\s*\(/iu;

function runsCloudCliLiteral(snippet: string): boolean {
  return containsCloudCliLiteral(snippet) && INLINE_PROCESS_START.test(snippet);
}

function containsCloudCliLiteral(value: string): boolean {
  const lower = value.toLowerCase();
  for (const command of CLOUD_CLI_COMMANDS) {
    if (containsDelimitedLiteral(lower, command)) {
      return true;
    }
  }
  return false;
}

function containsCredentialLikeLiteral(value: string): boolean {
  const lower = value.toLowerCase();
  return containsProtectedEnvPathReference(lower) || containsCredentialStoreLiteral(lower);
}

/** Credential-store markers (`.ssh`, `.aws`, `id_rsa`, `.npmrc`, …) without the `.env` family. */
export function containsCredentialStoreLiteral(value: string): boolean {
  const lower = value.toLowerCase();
  return CREDENTIAL_LITERAL_MARKERS.some((marker) => containsCredentialStoreMarker(lower, marker));
}

// A dotfile name starts a path segment: `~/.aws` and `'.ssh'` match, `mxgraph.aws4` does not.
function containsCredentialStoreMarker(lower: string, marker: string): boolean {
  let index = lower.indexOf(marker);
  while (index >= 0) {
    const previous = lower[index - 1] ?? "";
    if (!marker.startsWith(".") || !(isAsciiLetter(previous) || isAsciiDigit(previous))) {
      return true;
    }
    index = lower.indexOf(marker, index + 1);
  }
  return false;
}

/** True when the text names a protected (non-template) `.env` file. */
export function containsProtectedEnvReference(value: string): boolean {
  return containsProtectedEnvPathReference(value.toLowerCase());
}

function containsEnvDumpLiteral(value: string): boolean {
  const lower = value.toLowerCase();
  return ENV_DUMP_INLINE_CODE_MARKERS.some((marker) => lower.includes(marker));
}

function isCredentialLikePath(pathValue: string): boolean {
  const lower = pathValue.toLowerCase();
  return (
    isProtectedEnvPathOperand(lower) ||
    lower.startsWith(".npmrc") ||
    lower.includes("/.npmrc") ||
    lower.startsWith(".pypirc") ||
    lower.includes("/.pypirc") ||
    lower.startsWith(".netrc") ||
    lower.includes("/.netrc") ||
    lower.startsWith(".ssh") ||
    lower.includes("~/.ssh") ||
    lower.includes("/.ssh") ||
    lower.startsWith(".gnupg") ||
    lower.includes("~/.gnupg") ||
    lower.includes("/.gnupg") ||
    lower.startsWith(".1password") ||
    lower.includes("~/.1password") ||
    lower.includes("/.1password") ||
    isPrivateKeyFilePath(lower) ||
    lower.startsWith(".aws") ||
    lower.includes("~/.aws") ||
    lower.includes("/.aws") ||
    lower.startsWith(".azure") ||
    lower.includes("~/.azure") ||
    lower.includes("/.azure") ||
    lower.startsWith(".config/gcloud") ||
    lower.includes("~/.config/gcloud") ||
    lower.includes("/.config/gcloud") ||
    lower.endsWith("/.docker/config.json") ||
    containsCredentialKeyword(lower)
  );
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
  if (commandName === "git" && args[0] === "clean" && args.some((arg) => arg.includes("f"))) {
    return true;
  }
  if (!INLINE_CODE_INTERPRETERS.has(commandName)) {
    return false;
  }
  return args.some((arg) => {
    const lower = arg.toLowerCase();
    return DESTRUCTIVE_INLINE_CODE_MARKERS.some((marker) => lower.includes(marker));
  });
}

function looksLikeSedExpression(value: string): boolean {
  return value.startsWith("s/") || value.startsWith("s#") || value.startsWith("/s/");
}

// The first non-option operand of sed/awk is the script/program text, not a
// file path, unless an explicit -e/-f style option already provided it.
function sedPathOperands(args: readonly string[]): readonly string[] {
  const scriptProvided = args.some(isSedScriptOption);
  const operands: string[] = [];
  let scriptSeen = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") {
      continue;
    }
    const skippedArguments = consumeSedOption(args, index, operands);
    if (skippedArguments !== undefined) {
      index += skippedArguments;
      continue;
    }
    if (arg.startsWith("-") && arg !== "-") {
      continue;
    }
    if (!scriptProvided && !scriptSeen) {
      scriptSeen = true;
      continue;
    }
    if (!looksLikeSedExpression(arg)) {
      operands.push(arg);
    }
  }
  return operands;
}

function consumeSedOption(args: readonly string[], index: number, operands: string[]): number | undefined {
  const arg = args[index] ?? "";
  if (arg === "-e" || arg === "--expression") {
    return 1;
  }
  if (arg === "-f" || arg === "--file") {
    pushPathOperand(operands, args[index + 1]);
    return 1;
  }
  if (arg.startsWith("--file=")) {
    pushPathOperand(operands, arg.slice("--file=".length));
    return 0;
  }
  return undefined;
}

function isSedScriptOption(arg: string): boolean {
  return (
    arg === "-e" ||
    arg === "--expression" ||
    arg.startsWith("--expression=") ||
    arg === "-f" ||
    arg === "--file" ||
    arg.startsWith("--file=") ||
    (arg.startsWith("-e") && arg.length > 2 && !arg.startsWith("--"))
  );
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

function containsDelimitedLiteral(value: string, literal: string): boolean {
  let index = value.indexOf(literal);
  while (index >= 0) {
    if (isLiteralBoundary(value[index - 1]) && isLiteralBoundary(value[index + literal.length])) {
      return true;
    }
    index = value.indexOf(literal, index + 1);
  }
  return false;
}

function isLiteralBoundary(character: string | undefined): boolean {
  return character === undefined || (!isAsciiLetter(character) && !isAsciiDigit(character) && character !== "_" && character !== "-");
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
