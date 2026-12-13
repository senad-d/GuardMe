import { basename, dirname, join } from "node:path";

import type { PolicyAction, RiskLevel } from "./action.ts";
import { curlFileAccess } from "./curl.ts";
import { credentialScanArgs, splitGrepArgs } from "./grep-args.ts";
import { prepareShellHeredocs } from "./heredocs.ts";
import { containsCredentialKeyword, isProtectedEnvFileSegment } from "./sensitive-paths.ts";
import { isAsciiDigit, isAsciiLetter, isShellIdentifier } from "./shell-identifiers.ts";
import { collapseByCharacter } from "./text-utils.ts";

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

export interface CommandPathAccess {
  readonly rawPath: string;
  readonly action: PolicyAction;
  /** Shell test operand (`test -d x`, `[ -e x ]`): only existence or metadata is observed. */
  readonly existenceOnly?: boolean;
  /** `cd` operand: later relative paths resolve there, so it keeps the project boundary. */
  readonly directoryChange?: boolean;
}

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
  /** Retains every path/action pair before compound or redirection aggregation. */
  readonly pathAccesses: readonly CommandPathAccess[];
  readonly credentialAccess: boolean;
}

export interface LocalScriptExecution {
  readonly rawPath: string;
  readonly invocation: string;
  readonly shellHint: boolean;
  readonly via: "direct" | "shell-wrapper";
}

export interface PackageScriptExecution {
  readonly rawPath: string;
  readonly invocation: string;
  readonly packageManager: "npm" | "pnpm" | "yarn" | "bun";
  readonly scriptName: string;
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
}

interface SegmentClassification extends CommandClassification {
  readonly priority: number;
}

type ShellQuote = "\"" | "'";

interface ShellSubcommand {
  readonly command: string;
  readonly syntax: "command substitution" | "process substitution" | "backtick substitution";
}

interface ShellTokenizerState {
  tokens: string[];
  current: string;
  quotedWord?: boolean;
  quote?: ShellQuote;
  ansiCQuote: boolean;
  escaped: boolean;
  index: number;
}

interface ShellOperatorToken {
  readonly token: string;
  readonly nextIndex: number;
}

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

interface UnwrappedExecutable {
  readonly commandName?: string;
  readonly args: readonly string[];
  readonly innerCommand?: string;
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
  readonly pathAccesses?: readonly CommandPathAccess[];
}

interface SegmentClassificationContext {
  readonly rawCommand: string;
  readonly commandName?: string;
  readonly args: readonly string[];
  readonly segmentTokens: readonly string[];
  readonly operandPaths: readonly string[];
  readonly inputRedirectionTargets: readonly string[];
  readonly targetPaths: readonly string[];
  readonly credentialAccess: boolean;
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
const SHELL_WRAPPERS = new Set(["sh", "bash", "zsh"]);
const PREFIX_WRAPPERS = new Set(["command", "builtin", "noglob", "nohup", "setsid", "exec", "sudo", "doas"]);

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
const SHELL_HARD_SEGMENT_BOUNDARY_TOKENS = new Set([";", "&&", "||", "|", "&"]);
const SHELL_COMMAND_POSITION_BOUNDARY_TOKENS = new Set(["(", "{", "then", "do", "else", "elif", "fi", "done", "esac"]);
const SHELL_CLOSING_SEGMENT_BOUNDARY_TOKENS = new Set([")", "}"]);
const ARITHMETIC_COMMAND_POSITION_TOKENS = new Set([";", "&&", "||", "|", "&", "{", "then", "do", "else", "elif", "if", "while", "until", "!"]);
const OUTPUT_REDIRECTION_TOKENS = new Set([">", ">>", ">|", "1>", "1>>", "1>|", "2>", "2>>", "2>|", "<>", "0<>"]);
// Read/write redirections must satisfy both read and write path policy.
const INPUT_REDIRECTION_TOKENS = new Set(["<", "0<", "<>", "0<>"]);
const FD_DUPLICATION_TOKENS = new Set([">&", "1>&", "2>&"]);
const REDIRECTION_TOKENS_WITH_TARGET = new Set([
  ...OUTPUT_REDIRECTION_TOKENS,
  ...INPUT_REDIRECTION_TOKENS,
  "<<",
  "0<<",
  "<<<",
  "0<<<",
  ">&",
  "1>&",
  "2>&",
  "<&",
  "0<&",
]);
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

export function classifyShellCommand(command: string): CommandClassification {
  return classifyShellCommandInternal(command, 0);
}

export function commandRuleMatchCandidates(command: string): readonly string[] {
  return commandRuleMatchCandidatesInternal(command, 0);
}

export function commandSegmentRuleMatchCandidates(command: string): readonly string[] {
  const candidates = new Set<string>();
  addCommandRuleCandidate(candidates, command);
  for (const fullSegment of segmentsWithFunctionCallsExpanded(stripFunctionDefinitionHeaders(tokenizeShellCommand(command)))) {
    // `cmd > a.log 2>&1` also meets a rule saved for `cmd`: the redirect
    // targets are checked by path policy on their own, not by the command rule.
    const bare = outputRedirectionsRemoved(fullSegment);
    for (const segment of bare.length === fullSegment.length ? [fullSegment] : [fullSegment, bare]) {
      if (segment !== fullSegment) {
        addCommandRuleCandidate(candidates, joinTokensAsRuleCommand(segment) ?? "");
      }
      const leadingWrapperCommand = leadingWrapperInvokedCommandText(segment);
      if (leadingWrapperCommand) {
        addCommandRuleCandidate(candidates, leadingWrapperCommand);
      }
      const strippedCommand = leadingWordsStrippedText(segment);
      if (strippedCommand) {
        addCommandRuleCandidate(candidates, strippedCommand);
      }
    }
  }
  return [...candidates];
}

// `>`, `>>`, `>|`, `2>`, `>&`, `2>&`: an output redirect or descriptor duplication; its target is the next token.
const OUTPUT_REDIRECTION_OPERATOR = /^\d?>>?[|&]?$/u;

function outputRedirectionsRemoved(tokens: readonly string[]): readonly string[] {
  return tokens.filter((token, index) => !OUTPUT_REDIRECTION_OPERATOR.test(token) && !OUTPUT_REDIRECTION_OPERATOR.test(tokens[index - 1] ?? ""));
}

/** The command without its output redirects and descriptor duplications (`> a.log 2>&1`). */
export function withoutOutputRedirections(text: string): string {
  return joinTokensAsRuleCommand(outputRedirectionsRemoved(tokenizeShellCommand(text))) ?? "";
}

export function extractExecutableCommandSegments(command: string): readonly ExecutableCommandSegment[] {
  return uniqueExecutableCommandSegments(extractExecutableCommandSegmentsInternal(command, 0, "top-level"));
}

export function detectLocalScriptExecutions(command: string): readonly LocalScriptExecution[] {
  return detectLocalScriptExecutionsInternal(command, 0);
}

export function detectPackageScriptExecutions(command: string): readonly PackageScriptExecution[] {
  return detectPackageScriptExecutionsInternal(command, 0);
}

const STDIN_SHELLS: ReadonlySet<string> = new Set(["sh", "bash", "zsh", "dash", "ksh"]);
// Flags that take the program text inline (heredocs become `-c`), so it is inspected, not read from input.
const INLINE_CODE_FLAGS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["shell", new Set(["-c"])],
  ["python", new Set(["-c", "-m"])],
  ["node", new Set(["-e", "-p", "--eval", "--print", "--test", "--run"])],
  ["perl", new Set(["-e", "-E"])],
  ["ruby", new Set(["-e"])],
  ["php", new Set(["-r"])],
]);
// Options whose next word is a value, not the script file.
const VALUE_OPTIONS: ReadonlySet<string> = new Set(["-r", "--require", "--import", "--loader", "--experimental-loader", "-W", "-X", "-I", "-d"]);
const PYTHON_NAME = /^python[\d.]*$/u;
const SUBSTITUTION_MARKER = /\$\(|`/u;

/**
 * True when a segment of the command runs a shell or interpreter on code it
 * reads from input instead of a script file or inline flag: `curl x | sh`,
 * `wget -O- x | bash -s`, `curl x | python3 -`, `curl x | node`,
 * `python3 <(curl x)`, `node < x.js`, `node <<< "$(curl x)"`.
 */
export function runsCodeFromInput(command: string): boolean {
  return extractExecutableCommandSegments(command).some((segment) => segmentRunsCodeFromInput(segment.normalizedText, command));
}

/** {@link runsCodeFromInput} for one segment of `command`; a pipe anywhere in the command counts as input. */
export function segmentRunsCodeFromInput(segmentText: string, command: string): boolean {
  const unwrapped = unwrapExecutable(tokenizeShellCommand(segmentText));
  const kind = codeRunnerKind(unwrapped.commandName ?? "");
  const inlineFlags = kind ? INLINE_CODE_FLAGS.get(kind) : undefined;
  if (!kind || !inlineFlags || unwrapped.innerCommand || unwrapped.args.some((arg) => inlineFlags.has(arg))) {
    return false;
  }
  // `rg x | head; node --version`: the interpreter prints and exits, it reads no program
  // (Mission my-shop: 20 approval prompts for this one segment).
  if (unwrapped.args.length > 0 && unwrapped.args.every((arg) => printsAndExits(kind, arg))) {
    return false;
  }
  const verdict = codeSourceFromArgs(unwrapped.args, kind === "shell");
  return verdict ?? (kind === "shell" || tokenizeShellCommand(command).includes("|"));
}

// `python -v` is verbose mode and still reads its program from input, so the short flags are per runner.
function printsAndExits(kind: string, arg: string): boolean {
  return arg === "--version" || arg === "--help" || (kind === "node" && arg === "-v") || (kind === "python" && arg === "-V");
}

function codeRunnerKind(commandName: string): string | undefined {
  if (STDIN_SHELLS.has(commandName)) {
    return "shell";
  }
  if (PYTHON_NAME.test(commandName)) {
    return "python";
  }
  return commandName === "nodejs" ? "node" : commandName;
}

// True: code comes from input. False: a script file names the code. Undefined: no operand, so stdin.
function codeSourceFromArgs(args: readonly string[], shell: boolean): boolean | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "<<<") {
      return SUBSTITUTION_MARKER.test(args[index + 1] ?? "");
    }
    if (arg === "-" || arg.startsWith("<") || (shell && arg === "-s")) {
      return true;
    }
    if (VALUE_OPTIONS.has(arg)) {
      index += 1;
    } else if (!arg.startsWith("-")) {
      return false;
    }
  }
  return undefined;
}

function detectLocalScriptExecutionsInternal(command: string, depth: number): readonly LocalScriptExecution[] {
  const executions: LocalScriptExecution[] = [];
  // `test "$(./hello.sh)" = hello`: a quoted substitution stays one token, so
  // scripts it runs are found through the substitution itself.
  for (const subcommand of depth < 5 ? extractExecutableShellSubcommands(command) : []) {
    executions.push(...detectLocalScriptExecutionsInternal(subcommand.command, depth + 1));
  }
  for (const segment of splitCommandSegments(tokenizeShellCommand(command))) {
    const unwrapped = unwrapExecutable(segment);
    if (unwrapped.innerCommand && depth < 5) {
      executions.push(...detectLocalScriptExecutionsInternal(unwrapped.innerCommand, depth + 1));
    }
    const execution = localScriptExecutionFromSegment(segment);
    if (execution) {
      executions.push(execution);
    }
  }
  return uniqueLocalScriptExecutions(executions);
}

function detectPackageScriptExecutionsInternal(command: string, depth: number): readonly PackageScriptExecution[] {
  const executions: PackageScriptExecution[] = [];
  // `x="$(npm run build)"`: found through the quoted substitution, as for local scripts.
  for (const subcommand of depth < 5 ? extractExecutableShellSubcommands(command) : []) {
    executions.push(...detectPackageScriptExecutionsInternal(subcommand.command, depth + 1));
  }
  for (const segment of splitCommandSegments(tokenizeShellCommand(command))) {
    const unwrapped = unwrapExecutable(segment);
    if (unwrapped.innerCommand && depth < 5) {
      executions.push(...detectPackageScriptExecutionsInternal(unwrapped.innerCommand, depth + 1));
    }
    const execution = packageScriptExecutionFromSegment(segment);
    if (execution) {
      executions.push(execution);
    }
  }
  return uniquePackageScriptExecutions(executions);
}

function classifyShellCommandInternal(command: string, depth: number): CommandClassification {
  const heredocs = prepareShellHeredocs(command);
  if (heredocs.error) {
    return classification({
      rawCommand: command,
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: heredocs.error,
      matchedPatterns: ["uninspectable-heredoc"],
      targetPaths: [],
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
    });
  }
  const tokens = tokenizeShellCommand(command);
  if (tokens.length === 0) {
    return classification({
      rawCommand: command,
      kind: "shell",
      primaryAction: "shell",
      risk: "low",
      reason: "Empty shell command.",
      matchedPatterns: [],
      targetPaths: [],
      hardDenied: false,
      dangerous: false,
      requiresUserDecision: false,
    });
  }

  const nestedClassifications = depth >= 5
    ? []
    : extractExecutableShellSubcommands(command).map((subcommand) =>
        withPriority(rebaseNestedClassification(command, subcommand, classifyShellCommandInternal(subcommand.command, depth + 1))),
      );
  // A call to a function defined here is classified as the body it runs.
  const segments = segmentsWithFunctionCallsExpanded(stripFunctionDefinitionHeaders(tokens));
  const classifications = [...nestedClassifications, ...segments.map((segment) => classifySegment(command, segment, depth))];
  const selected = [...classifications].sort((left, right) => right.priority - left.priority)[0];
  return selected
    ? aggregateCommandClassification(command, selected, classifications)
    : classification({
        rawCommand: command,
        kind: "shell",
        primaryAction: "shell",
        risk: "low",
        reason: "No classifiable shell command found.",
        matchedPatterns: [],
        targetPaths: [],
        hardDenied: false,
        dangerous: false,
        requiresUserDecision: false,
      });
}

// NOSONAR - this parser intentionally handles nested shell syntax in one pass.
function extractExecutableCommandSegmentsInternal( // NOSONAR
  command: string,
  depth: number,
  sourceKind: CommandSegmentSourceKind,
): readonly ExecutableCommandSegment[] {
  if (depth >= 6) {
    return [];
  }

  const definitions = stripFunctionDefinitionHeaders(tokenizeShellCommand(command));
  const tokens = definitions.tokens;
  if (tokens.length === 0) {
    return [];
  }

  const executableSegments: ExecutableCommandSegment[] = [];
  for (const subcommand of extractExecutableShellSubcommands(command)) {
    executableSegments.push(
      ...extractExecutableCommandSegmentsInternal(subcommand.command, depth + 1, sourceKindForSubcommand(subcommand)),
    );
  }

  for (const segmentTokens of segmentsWithFunctionCallsExpanded(definitions)) {
    const segmentText = joinTokensAsRuleCommand(segmentTokens);
    if (!segmentText) {
      continue;
    }
    // "done < file" or "} > log" leave a segment made only of redirections; it
    // runs nothing, and its file operands are already in the command's targets.
    if (isRedirectionOnlySegment(segmentTokens)) {
      continue;
    }
    // trap runs its first argument later: a function defined in this command
    // was already classified from its body, "-" resets, and a command string
    // is classified here as a nested command so the trap itself adds nothing.
    const trapBody = trapCommandBody(segmentTokens, definitions.names);
    if (trapBody !== undefined) {
      if (trapBody !== "") {
        executableSegments.push(...extractExecutableCommandSegmentsInternal(trapBody, depth + 1, "shell-wrapper"));
      }
      continue;
    }

    const unwrapped = unwrapExecutable(segmentTokens);
    if (unwrapped.innerCommand) {
      executableSegments.push(...extractExecutableCommandSegmentsInternal(unwrapped.innerCommand, depth + 1, "shell-wrapper"));
      continue;
    }

    const classified = classifySegment(segmentText, segmentTokens, depth);
    if (classified.commandName || classified.matchedPatterns.length > 0) {
      executableSegments.push(executableSegmentFromClassification(classified, segmentText, sourceKind));
    }

    const wrapperCommandName = unwrapped.commandName;
    const wrapperCommand = wrapperCommandName ? wrapperInvokedCommandText(wrapperCommandName, unwrapped.args) : undefined;
    if (wrapperCommand && wrapperCommandName) {
      executableSegments.push(
        ...extractExecutableCommandSegmentsInternal(
          wrapperCommand,
          depth + 1,
          sourceKindForWrapper(wrapperCommandName),
        ),
      );
    }
  }

  return executableSegments;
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
  readonly tokens: readonly string[];
  readonly names: ReadonlySet<string>;
  /** Bodies of the functions this command calls, which {@link expandFunctionCall} inlines. */
  readonly bodies: ReadonlyMap<string, readonly string[]>;
}

interface FunctionBodyRange {
  readonly name: string;
  readonly start: number;
  readonly end: number;
}

// "name () { ... }" and "function name { ... }" define a function; the header
// executes nothing and the body splits into ordinary segments once the header
// is gone. The names let trap recognise a locally defined cleanup function.
// A function the command calls loses its body here: each call is judged by the
// body with the call's arguments instead (`f() { docker compose "$@"; }; f ps`).
function stripFunctionDefinitionHeaders(tokens: readonly string[]): ShellFunctionDefinitions {
  const kept: string[] = [];
  const names = new Set<string>();
  const ranges: FunctionBodyRange[] = [];
  const redefined = new Set<string>();
  let index = 0;
  while (index < tokens.length) {
    const header = functionHeader(tokens, index);
    if (!header) {
      kept.push(tokens[index] ?? "");
      index += 1;
      continue;
    }
    if (names.has(header.name)) {
      redefined.add(header.name);
    }
    names.add(header.name);
    index += header.length;
    const end = compoundCommandEnd(tokens, index);
    if (end !== undefined && !tokens.slice(index, end).some((_token, offset) => functionHeader(tokens, index + offset))) {
      ranges.push({ name: header.name, start: kept.length, end: kept.length + end - index });
    }
  }
  const outside = kept.filter((_token, position) => !ranges.some((range) => position >= range.start && position < range.end));
  const expandable = new Map(ranges.filter((range) => !redefined.has(range.name)).map((range) => [range.name, kept.slice(range.start + 1, range.end - 1)] as const));
  const bodies = new Map([...expandable].filter(([name, body]) => isExpandableFunctionBody(body) && splitCommandSegments(outside).some((segment) => functionCallName(segment) === name)));
  const removed = ranges.filter((range) => bodies.has(range.name));
  return { tokens: kept.filter((_token, position) => !removed.some((range) => position >= range.start && position < range.end)), names, bodies };
}

function functionHeader(tokens: readonly string[], index: number): { readonly name: string; readonly length: number } | undefined {
  const token = tokens[index] ?? "";
  const next = tokens[index + 1] ?? "";
  if (token === "function" && SHELL_FUNCTION_NAME.test(next)) {
    return { name: next, length: tokens[index + 2] === "(" && tokens[index + 3] === ")" ? 4 : 2 };
  }
  if (SHELL_FUNCTION_NAME.test(token) && next === "(" && tokens[index + 2] === ")") {
    return { name: token, length: 3 };
  }
  return undefined;
}

// End (exclusive) of the `{ ... }` or `( ... )` body starting at `start`.
function compoundCommandEnd(tokens: readonly string[], start: number): number | undefined {
  const open = tokens[start];
  let close: string;
  if (open === "{") {
    close = "}";
  } else if (open === "(") {
    close = ")";
  } else {
    return undefined;
  }

  let depth = 0;
  for (let index = start; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (token === open) {
      depth += 1;
    } else if (token === close) {
      depth -= 1;
    }
    if (depth === 0) {
      return index + 1;
    }
  }
  return undefined;
}

function isExpandableFunctionBody(body: readonly string[]): boolean {
  if (body.some((token) => FUNCTION_POSITIONAL_CHANGERS.has(token) || FUNCTION_UNMAPPED_POSITIONAL.test(token))) {
    return false;
  }
  // `local label="$1"; shift; curl "$@"`: a plain `shift [n]` statement is followed through.
  return !body.includes("shift") || (!body.some((token) => FUNCTION_BRANCH_WORDS.has(token)) && splitCommandSegments(body).every((segment) => !segment.includes("shift") || shiftCount(segment) !== undefined));
}

function shiftCount(segment: readonly string[]): number | undefined {
  if (segment[0] !== "shift" || segment.length > 2) {
    return undefined;
  }
  if (segment.length === 1) {
    return 1;
  }
  const count = segment[1] ?? "";
  return /^\d+$/u.test(count) ? Number(count) : undefined;
}

function functionCallName(segment: readonly string[]): string | undefined {
  return segment.find((token) => !SHELL_LEADING_CONTROL_WORDS.has(token));
}

// Segments a call to a function defined in the same command runs: the body with
// `$@`, `$*` and `$1`..`$9` replaced by the call's arguments. Redirections on
// the call apply to the whole body, so they follow as a segment of their own,
// which is judged as `{ body; } > file` is.
function expandFunctionCall(segment: readonly string[], bodies: ReadonlyMap<string, readonly string[]>): readonly (readonly string[])[] | undefined {
  const index = segment.findIndex((token) => !SHELL_LEADING_CONTROL_WORDS.has(token));
  const body = bodies.get(segment[index] ?? "");
  if (!body) {
    return undefined;
  }
  const call = segment.slice(index + 1);
  const args = stripRedirectionOperands(call);
  const redirections = call.filter((token, position) => REDIRECTION_TOKENS_WITH_TARGET.has(token) || REDIRECTION_TOKENS_WITH_TARGET.has(call[position - 1] ?? ""));
  let remaining = args;
  const expanded: (readonly string[])[] = [];
  for (const statement of splitCommandSegments(body)) {
    const shifted = shiftCount(statement);
    if (shifted !== undefined) {
      remaining = remaining.slice(shifted);
      continue;
    }
    const current = remaining;
    expanded.push(statement.flatMap((token) => (token === "$@" || token === "$*" ? current : [token.replaceAll(FUNCTION_POSITIONAL, (_match, braced?: string, bare?: string) => current[Number(braced ?? bare) - 1] ?? "")])));
  }
  return [...expanded, ...(redirections.length > 0 ? [redirections] : [])];
}

function segmentsWithFunctionCallsExpanded(definitions: ShellFunctionDefinitions): readonly (readonly string[])[] {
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
  if (argument.startsWith("-")) {
    // trap -l / trap -p only print.
    return "";
  }
  if (SHELL_FUNCTION_NAME.test(argument)) {
    return definedFunctions.has(argument) ? "" : undefined;
  }
  return argument;
}

function isRedirectionOnlySegment(tokens: readonly string[]): boolean {
  let index = 0;
  while (index < tokens.length && (isEnvAssignment(tokens[index] ?? "") || SHELL_LEADING_CONTROL_WORDS.has(basename(tokens[index] ?? "").toLowerCase()))) {
    index += 1;
  }
  const first = tokens[index];
  return first !== undefined && (OUTPUT_REDIRECTION_TOKENS.has(first) || INPUT_REDIRECTION_TOKENS.has(first) || REDIRECTION_TOKENS_WITH_TARGET.has(first));
}

function executableSegmentFromClassification(
  classified: SegmentClassification,
  originalText: string,
  sourceKind: CommandSegmentSourceKind,
): ExecutableCommandSegment {
  const { priority: _priority, ...classificationWithoutPriority } = classified;
  const normalizedText = normalizeCommandText(classificationWithoutPriority.rawCommand || originalText);
  return {
    originalText,
    normalizedText,
    ...(classificationWithoutPriority.commandName ? { commandName: classificationWithoutPriority.commandName } : {}),
    action: classificationWithoutPriority.primaryAction,
    actions: classificationWithoutPriority.actions,
    risk: classificationWithoutPriority.risk,
    sourceKind,
    matchedPatterns: classificationWithoutPriority.matchedPatterns,
    targetPaths: classificationWithoutPriority.targetPaths,
    hardDenied: classificationWithoutPriority.hardDenied,
    dangerous: classificationWithoutPriority.dangerous,
    requiresUserDecision: classificationWithoutPriority.requiresUserDecision,
    reason: classificationWithoutPriority.reason,
    credentialAccess: classificationWithoutPriority.credentialAccess,
    classification: classificationWithoutPriority,
    matchCandidates: commandSegmentRuleMatchCandidates(normalizedText),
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

function uniqueExecutableCommandSegments(segments: readonly ExecutableCommandSegment[]): readonly ExecutableCommandSegment[] {
  const seen = new Set<string>();
  return segments.filter((segment) => {
    const key = `${segment.sourceKind}\u0000${segment.normalizedText}\u0000${segment.action}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

export function tokenizeShellCommand(command: string): readonly string[] {
  const heredocs = prepareShellHeredocs(command);
  if (heredocs.error) {
    return ["${GUARDME_UNINSPECTABLE_HEREDOC}"];
  }
  command = heredocs.command;
  const state = createShellTokenizerState();
  while (state.index < command.length) {
    advanceShellTokenizer(command, state);
  }
  pushShellTokenizerCurrent(state);
  return resolveCommandLookups(state.tokens);
}

const COMMAND_LOOKUP_TOKEN = /^\$\(\s*command\s+-v\s+([\w.+-]+)\s*\)$/u;
const COMMAND_START_TOKENS = new Set([";", "&&", "||", "|", "&", "(", "{", "then", "do", "else", "elif", "!"]);

// `"$(command -v node)" app.mjs` runs node: the lookup prints the path the
// name resolves to. Only the quoted form (one token) in command position is
// rewritten; as an argument it stays a path GuardMe cannot know.
function resolveCommandLookups(tokens: string[]): readonly string[] {
  let commandPosition = true;
  for (const [index, token] of tokens.entries()) {
    const lookedUp = commandPosition ? COMMAND_LOOKUP_TOKEN.exec(token)?.[1] : undefined;
    if (lookedUp) {
      tokens[index] = lookedUp;
    }
    commandPosition = COMMAND_START_TOKENS.has(token) || (commandPosition && (isEnvAssignment(token) || PREFIX_WRAPPERS.has(token)));
  }
  return tokens;
}

function createShellTokenizerState(): ShellTokenizerState {
  return { tokens: [], current: "", ansiCQuote: false, escaped: false, index: 0 };
}

function advanceShellTokenizer(command: string, state: ShellTokenizerState): void {
  const character = command[state.index] ?? "";
  if (consumeEscapedShellCharacter(state, character)) {
    return;
  }
  if (consumeAnsiCShellEscape(command, state, character)) {
    return;
  }
  if (consumeShellEscapeStart(command, state, character)) {
    return;
  }
  if (consumeShellQuoteBoundary(state, character)) {
    return;
  }
  if (consumeShellLineSeparator(command, state, character)) {
    return;
  }
  if (consumeShellWhitespace(state, character)) {
    return;
  }
  if (consumeShellComment(command, state, character)) {
    return;
  }
  if (consumeAnsiCQuotePrefix(command, state, character)) {
    return;
  }
  if (consumeUnquotedSubstitution(command, state, character)) {
    return;
  }
  if (consumeArithmeticCommand(command, state, character)) {
    return;
  }
  if (consumeShellOperatorToken(command, state, character)) {
    return;
  }

  state.current += character;
  state.index += 1;
}

function consumeEscapedShellCharacter(state: ShellTokenizerState, character: string): boolean {
  if (!state.escaped) {
    return false;
  }
  state.current += escapedShellOperatorToken(character, state.current);
  state.escaped = false;
  state.index += 1;
  return true;
}

function consumeAnsiCShellEscape(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote !== "'" || !state.ansiCQuote || character !== "\\") {
    return false;
  }
  const parsed = readAnsiCEscape(command, state.index);
  state.current += parsed.value;
  state.index = parsed.endIndex + 1;
  return true;
}

function consumeShellEscapeStart(command: string, state: ShellTokenizerState, character: string): boolean {
  if (character !== "\\" || state.quote === "'") {
    return false;
  }
  const next = command[state.index + 1];
  if (next && isShellLineSeparator(next)) {
    state.index += next === "\r" && command[state.index + 2] === "\n" ? 3 : 2;
    return true;
  }
  state.escaped = true;
  state.index += 1;
  return true;
}

function consumeShellQuoteBoundary(state: ShellTokenizerState, character: string): boolean {
  if (isShellQuote(character) && !state.quote) {
    state.quote = character;
    state.ansiCQuote = false;
    state.index += 1;
    return true;
  }
  if (character === state.quote) {
    state.quotedWord = true;
    state.quote = undefined;
    state.ansiCQuote = false;
    state.index += 1;
    return true;
  }
  return false;
}

function consumeShellLineSeparator(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote || !isShellLineSeparator(character)) {
    return false;
  }
  pushShellTokenizerCurrent(state);
  if (state.tokens.at(-1) !== ";") {
    state.tokens.push(";");
  }
  state.index += character === "\r" && command[state.index + 1] === "\n" ? 2 : 1;
  return true;
}

function consumeShellWhitespace(state: ShellTokenizerState, character: string): boolean {
  if (state.quote || !isShellWhitespace(character)) {
    return false;
  }
  pushShellTokenizerCurrent(state);
  state.index += 1;
  return true;
}

// `# note` runs nothing: an unquoted `#` that starts a word skips to the end of
// the line. `a#b`, `"#"`, `\#` and `${#x}` stay part of their word.
function consumeShellComment(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote || character !== "#" || state.current !== "" || state.quotedWord) {
    return false;
  }
  while (state.index < command.length && !isShellLineSeparator(command[state.index] ?? "")) {
    state.index += 1;
  }
  return true;
}

function consumeAnsiCQuotePrefix(command: string, state: ShellTokenizerState, character: string): boolean {
  const quote = command[state.index + 1];
  if (state.quote || character !== "$" || !isShellQuote(quote)) {
    return false;
  }
  state.quote = quote;
  state.ansiCQuote = quote === "'";
  state.index += 2;
  return true;
}

// `ps -g $(cat pid) -o pid`, `echo `ls; pwd` x`: an unquoted substitution stays
// part of its word, as a quoted one does, so its `)` or `;` does not end the
// outer command. The substituted command is checked as its own segment.
function consumeUnquotedSubstitution(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote) {
    return false;
  }
  let endIndex: number | undefined;
  if (character === "$" && command[state.index + 1] === "(") {
    const arithmetic = command[state.index + 2] === "(";
    const parsed = readBalancedParenthesizedSubcommand(command, state.index + (arithmetic ? 3 : 2));
    // Only consume an arithmetic expression with a matched `))`. A subshell
    // inside a command substitution can also start with `$((`.
    if (!parsed || (arithmetic && command[parsed.endIndex + 1] !== ")")) {
      return false;
    }
    endIndex = parsed.endIndex + (arithmetic ? 1 : 0);
  } else if (character === "`") {
    endIndex = readBacktickSubcommand(command, state.index + 1)?.endIndex;
  } else {
    return false;
  }
  if (endIndex === undefined) {
    return false;
  }
  state.current += command.slice(state.index, endIndex + 1);
  state.index = endIndex + 1;
  return true;
}

// `for ((i=0; i<10; i++))` and `((count++))` evaluate arithmetic and run no command: the
// `<` is a comparison, not a redirect, and the `;` separate expressions, not commands. The
// expression stays one word (a `$(...)` inside it is still checked as its own segment), and
// the command or loop header is judged as the no-op `: ((...))`. Only a matched `))` counts:
// `((a); b)` is a subshell in a subshell.
function consumeArithmeticCommand(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote || state.current !== "" || character !== "(" || command[state.index + 1] !== "(") {
    return false;
  }
  const previous = state.tokens.at(-1);
  if (previous !== undefined && previous !== "for" && !ARITHMETIC_COMMAND_POSITION_TOKENS.has(previous)) {
    return false;
  }
  const parsed = readBalancedParenthesizedSubcommand(command, state.index + 2);
  if (!parsed || command[parsed.endIndex + 1] !== ")") {
    return false;
  }
  if (previous === "for") {
    state.tokens.pop();
  }
  state.tokens.push(":", command.slice(state.index, parsed.endIndex + 2));
  state.index = parsed.endIndex + 2;
  return true;
}

function consumeShellOperatorToken(command: string, state: ShellTokenizerState, character: string): boolean {
  if (state.quote || !isShellOperatorStart(character, command[state.index + 1])) {
    return false;
  }
  pushShellTokenizerCurrent(state);
  const operator = readShellOperatorToken(command, state.index);
  state.tokens.push(operator.token);
  state.index = operator.nextIndex;
  return true;
}

function readShellOperatorToken(command: string, index: number): ShellOperatorToken {
  const character = command[index] ?? "";
  const next = command[index + 1];
  if (isRepeatedShellOperator(character, next)) {
    return { token: `${character}${next}`, nextIndex: index + 2 };
  }
  if (character === ">" && next === "&") {
    return { token: ">&", nextIndex: index + 2 };
  }
  if (character === ">" && next === "|") {
    return { token: ">|", nextIndex: index + 2 };
  }
  if (character === "<" && next === "<") {
    return readHereDocumentOperator(command, index);
  }
  if (character === "<" && (next === ">" || next === "&")) {
    return { token: `<${next}`, nextIndex: index + 2 };
  }
  if (isFileDescriptorRedirectionStart(character, next)) {
    return readFileDescriptorRedirectionOperator(command, index);
  }
  return { token: character, nextIndex: index + 1 };
}

function readHereDocumentOperator(command: string, index: number): ShellOperatorToken {
  return command[index + 2] === "<"
    ? { token: "<<<", nextIndex: index + 3 }
    : { token: "<<", nextIndex: index + 2 };
}

function readFileDescriptorRedirectionOperator(command: string, index: number): ShellOperatorToken {
  const character = command[index] ?? "";
  const next = command[index + 1] ?? "";
  const afterNext = command[index + 2];
  const clobber = next === ">" && afterNext === "|";
  const tokenLength = afterNext === next || afterNext === "&" || clobber || (character === "0" && afterNext === ">") ? 3 : 2;
  return { token: command.slice(index, index + tokenLength), nextIndex: index + tokenLength };
}

function pushShellTokenizerCurrent(state: ShellTokenizerState): void {
  if (state.current !== "" || state.quotedWord) {
    state.tokens.push(state.current);
    state.current = "";
    state.quotedWord = false;
  }
}

function isShellQuote(character: string | undefined): character is ShellQuote {
  return character === '"' || character === "'";
}

function isShellWhitespace(character: string): boolean {
  return character.trim() === "";
}

function isRepeatedShellOperator(character: string, next: string | undefined): boolean {
  return (character === ">" || character === "&" || character === "|") && next === character;
}

function isFileDescriptorRedirectionStart(character: string, next: string | undefined): boolean {
  return (character === "0" && next === "<") || ((character === "1" || character === "2") && next === ">");
}

function readAnsiCEscape(command: string, backslashIndex: number): { readonly value: string; readonly endIndex: number } {
  const escapeIndex = backslashIndex + 1;
  const escape = command[escapeIndex];
  if (escape === undefined) {
    return { value: "\\", endIndex: backslashIndex };
  }

  const simple = ANSI_C_SIMPLE_ESCAPES[escape];
  if (simple !== undefined) {
    return { value: simple, endIndex: escapeIndex };
  }

  if (escape === "x") {
    return readHexEscape(command, escapeIndex, 2);
  }
  if (escape === "u") {
    return readHexEscape(command, escapeIndex, 4);
  }
  if (escape === "U") {
    return readHexEscape(command, escapeIndex, 8);
  }
  if (isAsciiOctalDigit(escape)) {
    return readOctalEscape(command, escapeIndex);
  }
  if (escape === "c" && command[escapeIndex + 1]) {
    return { value: String.fromCodePoint((command.codePointAt(escapeIndex + 1) ?? 64) & 0x1f), endIndex: escapeIndex + 1 };
  }

  return { value: `\\${escape}`, endIndex: escapeIndex };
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

function classifySegment(rawCommand: string, segmentTokens: readonly string[], depth: number): SegmentClassification {
  const result = classifyExecutableSegment(rawCommand, segmentTokens, depth);
  if (!segmentTokens.includes("/dev/null") || !extractOutputRedirectionTargets(segmentTokens).some(isNullOutputSink)) {
    return result;
  }
  // Discarding output adds no risk, but the write still goes through path policy.
  const sink = "/dev/null";
  return {
    ...result,
    targetPaths: uniqueStrings([...result.targetPaths, sink]),
    pathAccesses: uniquePathAccesses([...result.pathAccesses, { rawPath: sink, action: "write" }]),
    actions: uniquePolicyActions([...result.actions, "write"]),
  };
}

function classifyExecutableSegment(rawCommand: string, segmentTokens: readonly string[], depth: number): SegmentClassification {
  const unwrapped = unwrapExecutable(segmentTokens);
  if (unwrapped.innerCommand) {
    const inner = withPriority(classifyShellCommandInternal(unwrapped.innerCommand, depth + 1));
    const redirection = wrapperRedirectionClassification(rawCommand, segmentTokens);
    if (!redirection) {
      return inner;
    }
    const redirectionWithPriority = withPriority(redirection);
    const selected = inner.priority > redirectionWithPriority.priority ? inner : redirectionWithPriority;
    return withPriority(aggregateCommandClassification(rawCommand, selected, [inner, redirectionWithPriority]));
  }

  const context = createSegmentClassificationContext(rawCommand, segmentTokens, unwrapped);
  if (!hasExecutableSegmentContext(context)) {
    return withPriority(noExecutableClassification(rawCommand));
  }

  const preWrapperClassification = classifyPreWrapperSegment(context);
  const wrapperClassification = !preWrapperClassification && depth < 5
    ? riskyWrapperCommandClassification(rawCommand, context.commandName, context.args, depth)
    : undefined;
  const classified = preWrapperClassification ?? wrapperClassification ?? classifyPostWrapperSegment(context) ?? genericShellClassification(context);
  return withPriority(mergeOutputRedirectionClassification(context, classified));
}

function mergeOutputRedirectionClassification(
  context: ExecutableSegmentClassificationContext,
  classified: CommandClassification,
): CommandClassification {
  const outputRedirection = outputRedirectionClassification(context);
  if (!outputRedirection) {
    return classified;
  }

  const classifiedWithPriority = withPriority(classified);
  const redirectionWithPriority = withPriority(outputRedirection);
  const selected = classifiedWithPriority.priority > redirectionWithPriority.priority
    ? classifiedWithPriority
    : redirectionWithPriority;
  return aggregateCommandClassification(context.rawCommand, selected, [classifiedWithPriority, redirectionWithPriority]);
}

function createSegmentClassificationContext(
  rawCommand: string,
  segmentTokens: readonly string[],
  unwrapped: UnwrappedExecutable,
): SegmentClassificationContext {
  const commandName = unwrapped.commandName;
  const args = unwrapped.args;
  const operandPaths = extractLikelyPathOperands(commandName, args);
  const inputRedirectionTargets = extractInputRedirectionTargets(segmentTokens);
  const targetPaths = uniqueStrings([...operandPaths, ...inputRedirectionTargets]);
  const credentialAccess = targetPaths.some(isCredentialLikePath);
  const inlineCode = inlineCodeSnippets(commandName, args);
  return {
    rawCommand,
    ...(commandName ? { commandName } : {}),
    args,
    segmentTokens,
    operandPaths,
    inputRedirectionTargets,
    targetPaths,
    credentialAccess,
    credentialLiteralAccess: !credentialAccess && credentialScanArgs(commandName, args, isGrepCommand(commandName)).some(containsCredentialLikeLiteral),
    cloudCliLiteralAccess: inlineCode.some(runsCloudCliLiteral),
    envDumpLiteralAccess: inlineCode.some(containsEnvDumpLiteral),
  };
}

function hasExecutableSegmentContext(context: SegmentClassificationContext): context is ExecutableSegmentClassificationContext {
  return typeof context.commandName === "string" && context.commandName !== "";
}

function noExecutableClassification(rawCommand: string): CommandClassification {
  return classification({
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
  });
}

function classifyPreWrapperSegment(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
  if (TEST_COMMANDS.has(context.commandName)) {
    return shellTestClassification(context);
  }
  if (isDynamicExecutableName(context.commandName)) {
    return segmentClassification(context, {
      kind: "hard-denied",
      primaryAction: "shell",
      risk: "hard-denied",
      reason: "Shell-expanded command names are denied because GuardMe cannot safely classify the executable.",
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

function shellTestClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
  return segmentClassification(context, {
    kind: "list",
    primaryAction: "list",
    risk: context.credentialAccess ? "dangerous" : "low",
    reason: "Shell test inspects path existence or metadata.",
    matchedPatterns: [context.commandName],
    pathAccesses: [
      ...context.operandPaths.map((rawPath) => ({ rawPath, action: "list" as const, existenceOnly: true })),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
    hardDenied: false,
    dangerous: context.credentialAccess,
    requiresUserDecision: context.credentialAccess,
    credentialAccess: context.credentialAccess,
  });
}

function classifyPostWrapperSegment(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
  return (
    classifyGuardedSegment(context) ??
    classifyMutationSegment(context) ??
    classifyReadListSegment(context) ??
    classifyAmbiguousSegment(context)
  );
}

function classifyGuardedSegment(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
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

function curlClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
  const access = curlFileAccess(stripRedirectionOperands(context.args));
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
    matchedPatterns: ["curl"],
    hardDenied: credential,
    dangerous: credential || dangerous,
    requiresUserDecision: dangerous && !credential,
    credentialAccess: credential,
  });
}

function outputRedirectionClassification(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
  const outputRedirectionTargets = extractOutputRedirectionTargets(context.segmentTokens);
  if (outputRedirectionTargets.length === 0) {
    return undefined;
  }
  const mutationTargets = outputRedirectionTargets.filter((target) => !isNullOutputSink(target));
  if (mutationTargets.length === 0) {
    return undefined;
  }
  const targetPaths = uniqueStrings([...context.inputRedirectionTargets, ...outputRedirectionTargets]);
  const dangerous = isOutsideishMutation(mutationTargets);
  return segmentClassification(context, {
    kind: "write",
    primaryAction: "write",
    risk: mutationRisk(mutationTargets),
    reason: "Shell redirection writes to a file.",
    matchedPatterns: ["redirection"],
    targetPaths,
    pathAccesses: redirectionPathAccesses(context.inputRedirectionTargets, outputRedirectionTargets),
    hardDenied: false,
    dangerous,
    requiresUserDecision: dangerous,
  });
}

function wrapperRedirectionClassification(rawCommand: string, segmentTokens: readonly string[]): CommandClassification | undefined {
  const inputTargets = extractInputRedirectionTargets(segmentTokens);
  const outputTargets = extractOutputRedirectionTargets(segmentTokens).filter((target) => !isNullOutputSink(target));
  if (inputTargets.length === 0 && outputTargets.length === 0) {
    return undefined;
  }
  const targetPaths = uniqueStrings([...inputTargets, ...outputTargets]);
  const pathAccesses = redirectionPathAccesses(inputTargets, outputTargets);
  if (targetPaths.some(isCredentialLikePath)) {
    return classification({
      rawCommand,
      kind: "hard-denied",
      primaryAction: "read",
      risk: "hard-denied",
      reason: "Credential-like file redirection detected on a shell wrapper.",
      matchedPatterns: ["credential-read"],
      targetPaths,
      pathAccesses,
      hardDenied: true,
      dangerous: true,
      requiresUserDecision: false,
      credentialAccess: true,
    });
  }
  if (outputTargets.length > 0) {
    const dangerous = isOutsideishMutation(outputTargets);
    return classification({
      rawCommand,
      kind: "write",
      primaryAction: "write",
      risk: mutationRisk(outputTargets),
      reason: "Shell redirection writes to a file.",
      matchedPatterns: ["redirection"],
      targetPaths,
      pathAccesses,
      hardDenied: false,
      dangerous,
      requiresUserDecision: dangerous,
    });
  }
  return classification({
    rawCommand,
    kind: "read",
    primaryAction: "read",
    risk: outsideishTargetPresent(inputTargets) ? "medium" : "low",
    reason: "Shell redirection reads from a file.",
    matchedPatterns: ["redirection"],
    targetPaths,
    pathAccesses,
    hardDenied: false,
    dangerous: false,
    requiresUserDecision: false,
  });
}

function classifyMutationSegment(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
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

function classifyFilesystemMutationCommand(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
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

function rmCommandClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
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

function moveOrRenameClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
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
function copyClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
  const reason = `${context.commandName} copies file operands.`;
  const operands = context.operandPaths;
  const destination = operands.at(-1);
  const targetDirectoryOption = context.args.some((arg) => arg === "-t" || arg.startsWith("--target-directory") || /^-[A-Za-z]*t/u.test(arg));
  if (targetDirectoryOption || destination === undefined || operands.length < 2) {
    return filesystemMutationClassification(context, "write", reason, [context.commandName]);
  }
  const dangerous = context.credentialAccess || isOutsideishMutation([destination]);
  return segmentClassification(context, {
    kind: "write",
    primaryAction: "write",
    risk: context.credentialAccess ? "dangerous" : mutationRisk([destination]),
    reason,
    matchedPatterns: [context.commandName],
    hardDenied: false,
    dangerous,
    requiresUserDecision: dangerous,
    credentialAccess: context.credentialAccess,
    pathAccesses: [
      ...pathAccessesForAction(operands.slice(0, -1), "read"),
      ...pathAccessesForAction([destination], "write"),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
  });
}

function filesystemMutationClassification(
  context: ExecutableSegmentClassificationContext,
  primaryAction: Extract<PolicyAction, "write" | "edit">,
  reason: string,
  matchedPatterns: readonly string[],
): CommandClassification {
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
): CommandClassification {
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
): CommandClassification {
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

function classifyReadListSegment(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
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

function readCommandClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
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

function classifyAmbiguousSegment(context: ExecutableSegmentClassificationContext): CommandClassification | undefined {
  if (!looksDestructiveButAmbiguous(context.commandName, context.args)) {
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

function genericShellClassification(context: ExecutableSegmentClassificationContext): CommandClassification {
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

function segmentClassification(context: SegmentClassificationContext, options: SegmentClassificationOptions): CommandClassification {
  const {
    targetPaths = context.targetPaths,
    pathAccesses = [
      ...pathAccessesForAction(context.operandPaths, options.primaryAction),
      ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
    ],
    ...classificationOptions
  } = options;
  return classification({ rawCommand: context.rawCommand, targetPaths, pathAccesses, ...classificationOptions });
}

function classification(options: ClassificationOptions): CommandClassification {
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
  };
}

function directoryChangePathAccesses(context: ExecutableSegmentClassificationContext): readonly CommandPathAccess[] {
  return [
    ...context.operandPaths.map((rawPath) => ({ rawPath, action: "list" as const, directoryChange: true })),
    ...pathAccessesForAction(context.inputRedirectionTargets, "read"),
  ];
}

function pathAccessesForAction(paths: readonly string[], action: PolicyAction): readonly CommandPathAccess[] {
  return paths.map((rawPath) => ({ rawPath, action }));
}

function redirectionPathAccesses(inputPaths: readonly string[], outputPaths: readonly string[]): readonly CommandPathAccess[] {
  return [...pathAccessesForAction(inputPaths, "read"), ...pathAccessesForAction(outputPaths, "write")];
}

function uniquePathAccesses(accesses: readonly CommandPathAccess[]): readonly CommandPathAccess[] {
  const seen = new Set<string>();
  return accesses.filter((access) => {
    // An existence-only test and a real access of the same path stay distinct.
    const key = `${access.action}\u0000${access.rawPath}\u0000${access.existenceOnly === true}\u0000${access.directoryChange === true}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

function commandRuleMatchCandidatesInternal(command: string, depth: number): readonly string[] {
  const candidates = new Set<string>();
  addCommandRuleCandidate(candidates, command);

  if (depth < 5) {
    addNestedCommandRuleCandidates(candidates, command, depth);
  }

  return [...candidates];
}

function addNestedCommandRuleCandidates(candidates: Set<string>, command: string, depth: number): void {
  for (const subcommand of extractExecutableShellSubcommands(command)) {
    addCommandRuleCandidatesFromNestedCommand(candidates, subcommand.command, depth);
  }
  for (const segment of segmentsWithFunctionCallsExpanded(stripFunctionDefinitionHeaders(tokenizeShellCommand(command)))) {
    addSegmentCommandRuleCandidates(candidates, segment, depth);
  }
}

function addSegmentCommandRuleCandidates(candidates: Set<string>, segment: readonly string[], depth: number): void {
  const segmentText = joinTokensAsRuleCommand(segment);
  if (segmentText) {
    addCommandRuleCandidate(candidates, segmentText);
  }

  const leadingWrapperCommand = leadingWrapperInvokedCommandText(segment);
  if (leadingWrapperCommand) {
    addCommandRuleCandidatesFromNestedCommand(candidates, leadingWrapperCommand, depth);
  }
  const strippedCommand = leadingWordsStrippedText(segment);
  if (strippedCommand) {
    addCommandRuleCandidate(candidates, strippedCommand);
  }

  const unwrapped = unwrapExecutable(segment);
  if (unwrapped.innerCommand) {
    addCommandRuleCandidatesFromNestedCommand(candidates, unwrapped.innerCommand, depth);
  }
  addWrapperCommandRuleCandidates(candidates, unwrapped, depth);
}

function addWrapperCommandRuleCandidates(candidates: Set<string>, unwrapped: UnwrappedExecutable, depth: number): void {
  if (!unwrapped.commandName) {
    return;
  }
  const wrapperCommand = wrapperInvokedCommandText(unwrapped.commandName, unwrapped.args);
  if (wrapperCommand) {
    addCommandRuleCandidatesFromNestedCommand(candidates, wrapperCommand, depth);
  }
}

function addCommandRuleCandidatesFromNestedCommand(candidates: Set<string>, command: string, depth: number): void {
  for (const candidate of commandRuleMatchCandidatesInternal(command, depth + 1)) {
    addCommandRuleCandidate(candidates, candidate);
  }
}

// The command with leading assignments and control words removed, so
// `FOO=1 sudo ls` still meets a `sudo *` deny rule.
function leadingWordsStrippedText(tokens: readonly string[]): string | undefined {
  const index = skipLeadingWords(tokens);
  return typeof index === "number" && index > 0 ? joinTokensAsCommand(tokens.slice(index)) : undefined;
}

function leadingWrapperInvokedCommandText(tokens: readonly string[]): string | undefined {
  const index = skipLeadingWords(tokens);
  if (index === "loop") {
    return "true";
  }
  if (index === undefined) {
    return undefined;
  }
  const commandName = basename(tokens[index] ?? "").toLowerCase();
  if (commandName === "env") {
    return commandAfterEnv(tokens, index);
  }
  if (isPrefixWrapper(tokens, index)) {
    return commandAfterPrefixWrapper(tokens, index, commandName);
  }
  return index > 0 ? joinTokensAsCommand(tokens.slice(index)) : undefined;
}

// Assignments and control words can interleave: `out=$(FOO=1 cmd)` tokenizes
// as `out=$ ( FOO=1 cmd`, and every leading word belongs before `cmd`.
function skipLeadingWords(tokens: readonly string[]): number | "loop" | undefined {
  let index = 0;
  let lastControlWord: string | undefined;
  while (index < tokens.length) {
    const word = basename(tokens[index] ?? "").toLowerCase();
    if (SHELL_LEADING_CONTROL_WORDS.has(word)) {
      lastControlWord = word;
    } else if (!isEnvAssignment(tokens[index] ?? "")) {
      break;
    }
    index += 1;
  }
  if (lastControlWord !== undefined && LOOP_HEADER_CONTROL_WORDS.has(lastControlWord)) return "loop";
  return index < tokens.length ? index : undefined;
}

function commandAfterEnv(tokens: readonly string[], index: number): string | undefined {
  const env = unwrapEnv(tokens, index + 1);
  return env.innerCommand ?? (env.index < tokens.length ? joinTokensAsCommand(tokens.slice(env.index)) : undefined);
}

function commandAfterPrefixWrapper(tokens: readonly string[], index: number, commandName: string): string | undefined {
  const commandIndex = skipPrefixWrapper(commandName, tokens, index + 1);
  return commandIndex < tokens.length ? joinTokensAsCommand(tokens.slice(commandIndex)) : undefined;
}

function addCommandRuleCandidate(candidates: Set<string>, command: string): void {
  const normalized = normalizeCommandText(command);
  if (normalized === "") {
    return;
  }

  candidates.add(normalized);
  const basenameCandidate = basenameExecutableRuleCandidate(command);
  if (basenameCandidate) {
    candidates.add(basenameCandidate);
  }
}

function basenameExecutableRuleCandidate(command: string): string | undefined {
  const tokens = [...tokenizeShellCommand(command)];
  const commandIndex = firstExecutableTokenIndex(tokens);
  if (commandIndex === undefined) {
    return undefined;
  }

  const token = tokens[commandIndex] ?? "";
  const executableBasename = basename(token);
  if (executableBasename === token) {
    return undefined;
  }

  tokens[commandIndex] = executableBasename;
  return normalizeCommandText(joinTokensAsRuleCommand(tokens) ?? "");
}

function firstExecutableTokenIndex(tokens: readonly string[]): number | undefined {
  for (let index = 0; index < tokens.length; index += 1) {
    const token = tokens[index] ?? "";
    if (isEnvAssignment(token) || SHELL_LEADING_CONTROL_WORDS.has(basename(token).toLowerCase())) {
      continue;
    }
    if (isShellControlToken(token)) {
      continue;
    }
    return index;
  }
  return undefined;
}

function normalizeCommandText(command: string): string {
  return collapseWhitespace(command.trim());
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

function collapseWhitespace(value: string): string {
  return collapseByCharacter(value, isShellWhitespace);
}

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
  const { priority: _priority, ...base } = selected;
  const targetPaths = uniqueStrings(classifications.flatMap((classification) => classification.targetPaths));
  const actions = uniquePolicyActions([base.primaryAction, ...classifications.flatMap((classification) => classification.actions)]);
  const matchedPatterns = uniqueStrings([
    ...base.matchedPatterns,
    ...classifications.flatMap((classification) => classification.matchedPatterns),
  ]);

  return {
    ...base,
    rawCommand,
    normalizedCommand: normalizeCommandText(rawCommand),
    actions,
    matchedPatterns,
    targetPaths,
    pathAccesses: uniquePathAccesses(classifications.flatMap((classification) => classification.pathAccesses)),
    credentialAccess: classifications.some((classification) => classification.credentialAccess),
  };
}

function splitCommandSegments(tokens: readonly string[]): readonly (readonly string[])[] {
  const segments: string[][] = [[]];
  for (const token of tokens) {
    const current = segments.at(-1);
    if (!current) {
      segments.push([]);
      continue;
    }

    if (isShellSegmentBoundaryToken(token, current.length === 0)) {
      if (current.length > 0) {
        segments.push([]);
      }
      continue;
    }
    current.push(token);
  }
  return segments.filter((segment) => segment.length > 0);
}

function extractExecutableShellSubcommands(command: string): readonly ShellSubcommand[] {
  const heredocs = prepareShellHeredocs(command);
  if (heredocs.error) {
    return [];
  }
  command = heredocs.command;
  const state: ShellSubcommandScanState = { subcommands: [], escaped: false, index: 0 };
  while (state.index < command.length) {
    advanceShellSubcommandScanner(command, state);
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
  if ((character !== "<" && character !== ">") || command[state.index + 1] !== "(") {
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
  addParsedShellSubcommand(state, parsed.command, syntax);
  state.index = parsed.endIndex + 1;
}

function addParsedShellSubcommand(state: ShellSubcommandScanState, command: string, syntax: ShellSubcommand["syntax"]): void {
  if (command.trim() !== "") {
    state.subcommands.push({ command, syntax });
  }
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

function unwrapExecutable(tokens: readonly string[]): UnwrappedExecutable {
  let index = skipLeadingEnvAssignments(tokens, 0);
  while (index < tokens.length) {
    const step = unwrapExecutableStep(tokens, index);
    if (step.result) {
      return step.result;
    }
    index = step.nextIndex;
  }
  return { args: [] };
}

function unwrapExecutableStep(tokens: readonly string[], index: number): { readonly nextIndex: number; readonly result?: UnwrappedExecutable } {
  const commandName = basename(tokens[index] ?? "").toLowerCase();
  const args = tokens.slice(index + 1);
  if (SHELL_LEADING_CONTROL_WORDS.has(commandName)) {
    // `$(FOO=1 cmd)`, `( FOO=1 cmd )`, `then FOO=1 cmd`: prefix assignments
    // after a control word still belong to the command that follows.
    return { nextIndex: skipLeadingEnvAssignments(tokens, index + 1) };
  }
  if (isPrefixWrapper(tokens, index)) {
    return { nextIndex: skipPrefixWrapper(commandName, tokens, index + 1) };
  }
  if (commandName === "env") {
    return unwrapEnvExecutableStep(tokens, index);
  }
  if (SHELL_WRAPPERS.has(commandName)) {
    const innerCommand = shellCommandString(args);
    if (innerCommand) {
      return { nextIndex: tokens.length, result: { args: [], innerCommand } };
    }
  }
  if (commandName === "trap") {
    // A quoted command string runs later exactly like a bash -c body.
    const argument = args[0];
    if (argument !== undefined && argument !== "" && !argument.startsWith("-") && !SHELL_FUNCTION_NAME.test(argument)) {
      return { nextIndex: tokens.length, result: { args: [], innerCommand: argument } };
    }
  }
  return { nextIndex: tokens.length, result: { commandName, args } };
}

function unwrapEnvExecutableStep(tokens: readonly string[], index: number): { readonly nextIndex: number; readonly result?: UnwrappedExecutable } {
  const env = unwrapEnv(tokens, index + 1);
  if (env.innerCommand) {
    return { nextIndex: tokens.length, result: { args: [], innerCommand: env.innerCommand } };
  }
  if (env.index >= tokens.length) {
    // `env` without a wrapped command prints the whole process environment.
    return { nextIndex: tokens.length, result: { commandName: "env", args: tokens.slice(index + 1) } };
  }
  return { nextIndex: env.index };
}

function skipLeadingEnvAssignments(tokens: readonly string[], startIndex: number): number {
  let index = startIndex;
  while (index < tokens.length && isEnvAssignment(tokens[index] ?? "")) {
    index += 1;
  }
  return index;
}

function localScriptExecutionFromSegment(tokens: readonly string[]): LocalScriptExecution | undefined {
  const executableIndex = localScriptExecutableTokenIndex(tokens);
  if (executableIndex === undefined) {
    return undefined;
  }

  const commandToken = tokens[executableIndex] ?? "";
  const commandName = basename(commandToken).toLowerCase();
  const args = tokens.slice(executableIndex + 1);
  const invocation = joinTokensAsCommand(tokens) ?? commandToken;

  if (SHELL_WRAPPERS.has(commandName)) {
    const scriptPath = shellWrapperScriptPath(args);
    return scriptPath ? { rawPath: scriptPath, invocation, shellHint: true, via: "shell-wrapper" } : undefined;
  }

  if (commandToken === "." || commandName === "source") {
    const scriptPath = args.find((arg) => arg !== "--" && !arg.startsWith("-"));
    return scriptPath ? { rawPath: scriptPath, invocation, shellHint: true, via: "shell-wrapper" } : undefined;
  }

  if (isLocalScriptExecutableToken(commandToken) && !isProjectBuildWrapper(commandToken)) {
    return { rawPath: commandToken, invocation, shellHint: false, via: "direct" };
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

function localScriptExecutableTokenIndex(tokens: readonly string[]): number | undefined {
  let index = 0;
  while (index < tokens.length && isEnvAssignment(tokens[index] ?? "")) {
    index += 1;
  }

  while (index < tokens.length) {
    const token = tokens[index] ?? "";
    const commandName = basename(token).toLowerCase();
    if (SHELL_LEADING_CONTROL_WORDS.has(commandName) || isShellControlToken(token)) {
      index += 1;
      continue;
    }
    if (isPrefixWrapper(tokens, index)) {
      index = skipPrefixWrapper(commandName, tokens, index + 1);
      continue;
    }
    if (commandName === "env") {
      const env = unwrapEnv(tokens, index + 1);
      if (env.innerCommand) {
        return undefined;
      }
      index = env.index;
      continue;
    }
    return index < tokens.length ? index : undefined;
  }
  return undefined;
}

const SHELL_OPTIONS_WITH_VALUE = new Set(["-o", "+o", "--init-file", "--rcfile"]);

// `-n` (also in a group such as `-nv`) only checks syntax. If any `+` option
// is present, inspect conservatively: `+n` or `+o noexec` can turn noexec off.
function shellWrapperScriptPath(args: readonly string[]): string | undefined {
  let syntaxCheckOnly = false;
  let plusOption = false;
  let index = 0;
  for (; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") {
      index += 1;
      break;
    }
    if (isShellCommandStringOption(arg)) {
      return undefined;
    }
    if (!arg.startsWith("-") && !arg.startsWith("+")) {
      break;
    }
    plusOption ||= arg.startsWith("+");
    syntaxCheckOnly ||= arg.includes("n") && /^-[A-Za-z]+$/u.test(arg);
    if (SHELL_OPTIONS_WITH_VALUE.has(arg)) {
      index += 1;
    }
  }
  return syntaxCheckOnly && !plusOption ? undefined : args[index];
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

function uniqueLocalScriptExecutions(executions: readonly LocalScriptExecution[]): readonly LocalScriptExecution[] {
  const seen = new Set<string>();
  return executions.filter((execution) => {
    const key = `${execution.rawPath}\u0000${execution.invocation}\u0000${execution.shellHint}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

function packageScriptExecutionFromSegment(tokens: readonly string[]): PackageScriptExecution | undefined {
  const unwrapped = unwrapExecutable(tokens);
  if (unwrapped.innerCommand || !isPackageManager(unwrapped.commandName)) {
    return undefined;
  }

  const scriptName = packageScriptName(unwrapped.commandName, unwrapped.args);
  if (!scriptName) {
    return undefined;
  }

  return {
    rawPath: packageScriptPackageJsonPath(unwrapped.args),
    invocation: joinTokensAsCommand(tokens) ?? `${unwrapped.commandName} ${scriptName}`,
    packageManager: unwrapped.commandName,
    scriptName,
  };
}

function packageScriptName(commandName: PackageScriptExecution["packageManager"], args: readonly string[]): string | undefined {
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

function isPackageManager(commandName: string | undefined): commandName is PackageScriptExecution["packageManager"] {
  return commandName === "npm" || commandName === "pnpm" || commandName === "yarn" || commandName === "bun";
}

function uniquePackageScriptExecutions(executions: readonly PackageScriptExecution[]): readonly PackageScriptExecution[] {
  const seen = new Set<string>();
  return executions.filter((execution) => {
    const key = `${execution.rawPath}\u0000${execution.invocation}\u0000${execution.scriptName}`;
    if (seen.has(key)) {
      return false;
    }
    seen.add(key);
    return true;
  });
}

function riskyWrapperCommandClassification(
  rawCommand: string,
  commandName: string,
  args: readonly string[],
  depth: number,
): CommandClassification | undefined {
  if (commandName === "unshare" && unshareMovesCommand(args)) {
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
  const invokedCommand = wrapperInvokedCommandText(commandName, args);
  if (!invokedCommand) {
    return undefined;
  }

  const classified = classifyShellCommandInternal(invokedCommand, depth + 1);
  if (!classified.hardDenied && classified.risk !== "dangerous") {
    return undefined;
  }

  return {
    ...classified,
    rawCommand,
    normalizedCommand: normalizeCommandText(rawCommand),
    reason: `Command wrapper '${commandName}' invokes a guarded command: ${classified.reason}`,
    matchedPatterns: [commandName, ...classified.matchedPatterns],
  };
}

function wrapperInvokedCommandText(commandName: string, args: readonly string[]): string | undefined {
  if (commandName === "find") {
    return findExecCommandText(args);
  }
  if (commandName === "xargs" || commandName === "parallel") {
    return commandTextAfterOptions(args, WRAPPER_OPTIONS_WITH_VALUES);
  }
  if (commandName === "eval") {
    return evalCommandText(args);
  }
  if (commandName === "exec") {
    return commandTextAfterOptions(args, EXEC_OPTIONS_WITH_VALUES);
  }
  // setsid: how an agent detaches a server it starts (Mission my-shop); its options -c, -f, -w take no value.
  if (commandName === "nohup" || commandName === "time" || commandName === "setsid") {
    return commandTextAfterOptions(args, EMPTY_OPTIONS_WITH_VALUES);
  }
  if (commandName === "nice") {
    return niceCommandText(args);
  }
  if (commandName === "timeout" || commandName === "gtimeout") {
    return timeoutCommandText(args);
  }
  if (commandName === "watch") {
    return commandTextAfterOptions(args, WATCH_OPTIONS_WITH_VALUES);
  }
  if (commandName === "npx" || commandName === "bunx") {
    return packageRunnerCommandText(args);
  }
  if (commandName === "npm" || commandName === "pnpm" || commandName === "yarn" || commandName === "bun") {
    return packageManagerInvokedCommandText(args);
  }
  if (commandName === "xvfb-run") {
    return commandTextAfterOptions(args, XVFB_RUN_OPTIONS_WITH_VALUES);
  }
  if (commandName === "unshare") {
    return unshareCommandText(args);
  }
  if (commandName === "script") {
    return scriptCommandText(args);
  }
  if (commandName === "zutty") {
    return terminalCommandText(args);
  }
  if (commandName === "uvx") {
    return commandTextAfterOptions(args, UVX_OPTIONS_WITH_VALUES);
  }
  return undefined;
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
const EXEC_OPTIONS_WITH_VALUES = new Set(["-a"]);
const WRAPPER_OPTIONS_WITH_VALUES = new Set(["-I", "-i", "-E", "-n", "-L", "-s", "-P", "-d", "--replace", "--eof", "--max-args", "--max-lines", "--max-chars", "--max-procs", "--delimiter"]);
const SUDO_DOAS_OPTIONS_WITH_VALUES = new Set(["-C", "-T", "-g", "-h", "-p", "-u", "--chdir", "--close-from", "--command-timeout", "--group", "--host", "--prompt", "--user"]);
const COMMAND_BUILTIN_OPTIONS_WITH_VALUES = new Set<string>();
const ENV_OPTIONS_WITH_VALUES = new Set(["-C", "--chdir", "-u", "--unset"]);
const TIMEOUT_OPTIONS_WITH_VALUES = new Set(["-s", "--signal", "-k", "--kill-after"]);
const WATCH_OPTIONS_WITH_VALUES = new Set(["-n", "--interval"]);
const PACKAGE_MANAGER_SUBCOMMANDS = new Set(["exec", "x", "dlx"]);
const PACKAGE_SCRIPT_ALIASES = new Set(["start", "stop", "restart", "test"]);
const PACKAGE_MANAGER_OPTIONS_WITH_VALUES = new Set(["-C", "--cwd", "--dir", "--prefix", "--cache", "--userconfig", "--registry", "--global-folder"]);
const PACKAGE_MANAGER_CWD_OPTIONS_WITH_VALUES = new Set(["-C", "--cwd", "--dir", "--prefix"]);
const PACKAGE_MANAGER_CWD_LONG_OPTIONS_WITH_VALUES = [...PACKAGE_MANAGER_CWD_OPTIONS_WITH_VALUES].filter((option) => option.startsWith("--"));
const PACKAGE_EXEC_OPTIONS_WITH_VALUES = new Set(["-p", "--package", "--cache", "--userconfig", "--registry", "--prefix"]);

function evalCommandText(args: readonly string[]): string | undefined {
  return args.length > 0 ? args.join(" ") : undefined;
}

function shellCommandString(args: readonly string[]): string | undefined {
  for (const [index, arg] of args.entries()) {
    if (arg === "--") {
      continue;
    }
    if (isShellCStringOption(arg)) {
      return args[index + 1];
    }
    if (isInlineShellCStringOption(arg)) {
      return arg.slice(2);
    }
  }
  return undefined;
}

function isShellCommandStringOption(arg: string): boolean {
  return isShellCStringOption(arg) || isInlineShellCStringOption(arg);
}

function isShellCStringOption(arg: string): boolean {
  return hasShortOptionFlag(arg, "c");
}

function isInlineShellCStringOption(arg: string): boolean {
  return arg.startsWith("-c") && arg.length > 2 && !isShellCStringOption(arg);
}

function unwrapEnv(tokens: readonly string[], startIndex: number): { readonly index: number; readonly innerCommand?: string } {
  let index = startIndex;
  while (index < tokens.length) {
    const step = readEnvUnwrapStep(tokens, index);
    if (step.result) {
      return step.result;
    }
    if (step.nextIndex === undefined) {
      break;
    }
    index = step.nextIndex;
  }
  return { index };
}

function readEnvUnwrapStep(
  tokens: readonly string[],
  index: number,
): { readonly nextIndex?: number; readonly result?: { readonly index: number; readonly innerCommand?: string } } {
  const token = tokens[index] ?? "";
  if (token === "--") {
    return { result: { index: index + 1 } };
  }
  if (token === "-S" || token === "--split-string") {
    return { result: envSplitStringResult(tokens, index) };
  }
  if (token.startsWith("--split-string=")) {
    return { result: { index: tokens.length, innerCommand: token.slice("--split-string=".length) } };
  }
  if (token.startsWith("-S") && token.length > 2) {
    return { result: { index: tokens.length, innerCommand: token.slice(2) } };
  }
  if (ENV_OPTIONS_WITH_VALUES.has(token)) {
    return { nextIndex: index + 2 };
  }
  if (hasInlineLongOptionValue(token, ENV_OPTIONS_WITH_VALUES) || token.startsWith("-") || isEnvAssignment(token)) {
    return { nextIndex: index + 1 };
  }
  return {};
}

function envSplitStringResult(tokens: readonly string[], index: number): { readonly index: number; readonly innerCommand?: string } {
  const innerCommand = tokens[index + 1];
  return innerCommand ? { index: tokens.length, innerCommand } : { index: index + 1 };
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

function findExecCommandText(args: readonly string[]): string | undefined {
  const commands: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    if (!FIND_EXEC_OPTIONS.has(args[index] ?? "")) {
      continue;
    }

    const commandTokens: string[] = [];
    index += 1;
    while (index < args.length && !isFindExecTerminator(args[index] ?? "")) {
      commandTokens.push(args[index] ?? "");
      index += 1;
    }

    const command = joinTokensAsCommand(commandTokens.filter((token) => token !== "{}" && token !== "{}+"));
    if (command) {
      commands.push(command);
    }
  }

  return commands.length > 0 ? commands.join(" ; ") : undefined;
}

function isFindExecTerminator(token: string): boolean {
  return token === ";" || token === String.raw`\;` || token === "+";
}

function niceCommandText(args: readonly string[]): string | undefined {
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
    return joinTokensAsCommand(args.slice(index));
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

// script(1) gives a TUI under test a pseudo-terminal. util-linux takes the
// command as one shell string (`-c`, also last in a cluster such as `-qefc`);
// BSD takes it as words after the typescript file. Without a command it
// starts a shell that reads its input, judged as a bare `sh`.
function scriptCommandText(args: readonly string[]): string | undefined {
  for (const [index, arg] of args.entries()) {
    if (arg === "--command" || /^-[A-Za-z]*c$/u.test(arg)) {
      return args[index + 1] ?? "sh";
    }
    if (arg.startsWith("--command=")) {
      return arg.slice("--command=".length);
    }
  }
  const fileIndex = firstNonOptionIndex(args, SCRIPT_OPTIONS_WITH_VALUES);
  return (fileIndex === undefined ? undefined : joinTokensAsCommand(args.slice(fileIndex + 1))) ?? "sh";
}

// `zutty -e cmd args`: everything after -e is the command the terminal runs; without -e it only opens a window.
function terminalCommandText(args: readonly string[]): string | undefined {
  const index = args.indexOf("-e");
  return index < 0 ? undefined : joinTokensAsCommand(args.slice(index + 1));
}

// unshare runs the command in new namespaces (`--net` takes the network away),
// so it is judged by the command it runs. Without one it starts a shell, judged
// as a bare `sh`; `--help` and `--version` only print.
function unshareCommandText(args: readonly string[]): string | undefined {
  const command = commandTextAfterOptions(args, UNSHARE_OPTIONS_WITH_VALUES);
  if (command) {
    return command;
  }
  return args.some((arg) => ["-h", "--help", "-V", "--version"].includes(arg)) ? undefined : "sh";
}

function unshareMovesCommand(args: readonly string[]): boolean {
  return args.slice(0, firstNonOptionIndex(args, UNSHARE_OPTIONS_WITH_VALUES)).some((arg) => UNSHARE_RISKY_OPTION.test(arg));
}

function timeoutCommandText(args: readonly string[]): string | undefined {
  const durationIndex = firstNonOptionIndex(args, TIMEOUT_OPTIONS_WITH_VALUES);
  return durationIndex === undefined ? undefined : joinTokensAsCommand(args.slice(durationIndex + 1));
}

function commandTextAfterOptions(args: readonly string[], optionsWithValues: ReadonlySet<string>): string | undefined {
  const commandIndex = firstNonOptionIndex(args, optionsWithValues);
  return commandIndex === undefined ? undefined : joinTokensAsCommand(args.slice(commandIndex));
}

function packageRunnerCommandText(args: readonly string[]): string | undefined {
  const callCommand = packageRunnerCallCommand(args);
  if (callCommand) {
    return callCommand;
  }
  const commandIndex = firstNonOptionIndex(args, PACKAGE_EXEC_OPTIONS_WITH_VALUES);
  if (commandIndex === undefined) {
    return undefined;
  }
  return joinTokensAsCommand(args.slice(commandIndex).filter((token) => token !== "--"));
}

function packageRunnerCallCommand(args: readonly string[]): string | undefined {
  let index = 0;
  while (index < args.length) {
    const step = readPackageRunnerCallStep(args, index);
    if (step.kind === "command") {
      return step.command;
    }
    if (step.stop) {
      return undefined;
    }
    index = step.nextIndex;
  }
  return undefined;
}

function readPackageRunnerCallStep(
  args: readonly string[],
  index: number,
): { readonly kind: "command"; readonly command?: string } | { readonly kind: "advance"; readonly nextIndex: number; readonly stop?: boolean } {
  const arg = args[index] ?? "";
  if (arg === "--") {
    return { kind: "advance", nextIndex: index + 1, stop: true };
  }
  if (arg === "-c" || arg === "--call") {
    return { kind: "command", command: args[index + 1] };
  }
  if (arg.startsWith("--call=")) {
    return { kind: "command", command: arg.slice("--call=".length) };
  }
  if (arg.startsWith("-c") && arg.length > 2) {
    return { kind: "command", command: arg.slice(2) };
  }
  if (PACKAGE_EXEC_OPTIONS_WITH_VALUES.has(arg)) {
    return { kind: "advance", nextIndex: index + 2 };
  }
  if (hasInlineLongOptionValue(arg, PACKAGE_EXEC_OPTIONS_WITH_VALUES)) {
    return { kind: "advance", nextIndex: index + 1 };
  }
  return { kind: "advance", nextIndex: index + 1, stop: !arg.startsWith("-") || arg === "-" };
}

function packageManagerInvokedCommandText(args: readonly string[]): string | undefined {
  const subcommand = packageManagerSubcommand(args);
  if (!subcommand || !PACKAGE_MANAGER_SUBCOMMANDS.has(subcommand.name)) {
    return undefined;
  }
  return packageRunnerCommandText(args.slice(subcommand.index + 1));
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

function inlineCodeSnippets(commandName: string | undefined, args: readonly string[]): readonly string[] {
  if (!commandName || !INLINE_CODE_INTERPRETERS.has(commandName)) {
    return [];
  }

  const snippets: string[] = [];
  for (const [index, arg] of args.entries()) {
    if (arg === "--") {
      break;
    }
    if (arg === "-c" || arg === "-e" || arg === "-E" || arg === "-r" || arg === "-p" || arg === "--eval" || arg === "--print") {
      const snippet = args[index + 1];
      if (snippet) {
        snippets.push(snippet);
      }
      continue;
    }
    if (arg.startsWith("--eval=")) {
      snippets.push(arg.slice("--eval=".length));
      continue;
    }
    if ((arg.startsWith("-e") || arg.startsWith("-E") || arg.startsWith("-r")) && arg.length > 2) {
      snippets.push(arg.slice(2));
    }
  }
  return snippets;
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

function extractLikelyPathOperands(commandName: string | undefined, args: readonly string[]): readonly string[] {
  if (!commandName) {
    return [];
  }
  const operands = stripRedirectionOperands(args);
  if (GREP_COMMANDS.has(commandName)) {
    return grepPathOperands(operands, commandName === "rg");
  }
  if (TEST_COMMANDS.has(commandName)) {
    return testPathOperands(operands);
  }
  switch (commandName) {
    case "find":
      return findPathOperands(operands);
    case "cd": {
      // A bare cd or cd - still requires a path check.
      const directories = operands.filter((arg) => !arg.startsWith("-"));
      return directories.length > 0 ? directories : ["~"];
    }
    case "tee":
      return operands.filter((arg) => !arg.startsWith("-"));
    case "head": {
      // A computed line/byte count is not a path. Filenames after it still are.
      const first = firstNonOptionIndex(operands, HEAD_COUNT_OPTIONS);
      return first === undefined ? [] : operands.slice(first);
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
      return genericPathOperands(commandName, operands);
  }
}

function genericPathOperands(commandName: string, args: readonly string[]): readonly string[] {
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
    return args.filter((arg) => !arg.startsWith("-") && !isShellControlToken(arg) && !arg.includes("="));
  }
  return [];
}

// `>& file` writes the file like `> file`; `>&2`, `2>&1` and `>&2-` only duplicate or move a descriptor.
function extractOutputRedirectionTargets(tokens: readonly string[]): readonly string[] {
  return [
    ...extractFileRedirectionTargets(tokens, OUTPUT_REDIRECTION_TOKENS),
    ...extractFileRedirectionTargets(tokens, FD_DUPLICATION_TOKENS).filter((target) => !/^(?:\d+-?|-)$/u.test(target)),
  ];
}

function extractInputRedirectionTargets(tokens: readonly string[]): readonly string[] {
  return extractFileRedirectionTargets(tokens, INPUT_REDIRECTION_TOKENS);
}

function extractFileRedirectionTargets(tokens: readonly string[], redirectionTokens: ReadonlySet<string>): readonly string[] {
  const targets: string[] = [];
  for (const [index, token] of tokens.entries()) {
    const target = tokens[index + 1];
    if (redirectionTokens.has(token) && target && isFileRedirectionTarget(target)) {
      targets.push(target);
    }
  }
  return targets;
}

function stripRedirectionOperands(args: readonly string[]): readonly string[] {
  const stripped: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (REDIRECTION_TOKENS_WITH_TARGET.has(arg)) {
      index += 1;
      continue;
    }
    stripped.push(arg);
  }
  return stripped;
}

function isFileRedirectionTarget(token: string): boolean {
  return token !== "&" && !token.startsWith("&") && token !== "-";
}

const HEAD_COUNT_OPTIONS = new Set(["-n", "--lines", "-c", "--bytes"]);

function grepPathOperands(args: readonly string[], recursiveByDefault = false): readonly string[] {
  const split = splitGrepArgs(args, recursiveByDefault);
  if (split.operands.length > 0) {
    return uniqueStrings([...split.operands, ...split.optionFiles]);
  }
  const searchesTree = recursiveByDefault || grepArgsAreRecursive(args);
  return uniqueStrings([...(searchesTree ? ["."] : []), ...split.optionFiles]);
}

function grepArgsAreRecursive(args: readonly string[]): boolean {
  return args.some((arg) => arg === "--recursive" || hasShortOptionFlag(arg, "r"));
}

const FIND_GLOBAL_SYMLINK_OPTIONS = new Set(["-H", "-L", "-P"]);

function findPathOperands(args: readonly string[]): readonly string[] {
  const paths: string[] = [];
  let afterDoubleDash = false;
  for (const arg of args) {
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
    paths.push(arg);
  }
  return paths.length > 0 ? paths : ["."];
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
  return uniqueStrings(
    operands.filter((arg): arg is string => arg !== undefined && arg !== "]" && arg !== "]]" && !isShellControlToken(arg)),
  );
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

function hasShortOptionFlag(arg: string, flag: string): boolean {
  if (!arg.startsWith("-") || arg.startsWith("--") || arg.length <= 1) {
    return false;
  }
  const flags = arg.slice(1);
  return [...flags].every(isAsciiLetter) && flags.toLowerCase().includes(flag.toLowerCase());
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

function isShellOperatorStart(character: string, next: string | undefined): boolean {
  return (
    character === ";" ||
    character === "&" ||
    character === "|" ||
    character === "(" ||
    character === ")" ||
    character === ">" ||
    character === "<" ||
    (character === "0" && next === "<") ||
    ((character === "1" || character === "2") && next === ">")
  );
}

function escapedShellOperatorToken(character: string, currentToken: string): string {
  return currentToken === "" && isShellOperatorStart(character, undefined) ? `\\${character}` : character;
}

function isShellSegmentBoundaryToken(token: string, atCommandPosition: boolean): boolean {
  return (
    SHELL_HARD_SEGMENT_BOUNDARY_TOKENS.has(token) ||
    SHELL_CLOSING_SEGMENT_BOUNDARY_TOKENS.has(token) ||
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
