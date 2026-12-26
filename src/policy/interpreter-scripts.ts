import { basename, extname } from "node:path";

import {
  PROCESS_ENVIRONMENT_FILE,
  containsCredentialStoreLiteral,
  containsProtectedEnvReference,
  extractExecutableCommandSegments,
  quoteCommandToken,
  type ProgramSource,
} from "./commands.ts";
import { isBelowUnknownFolder, secretUseAt } from "./code-words.ts";
import { prepareShellHeredocs, type HeredocInput } from "./heredocs.ts";
import type { ExtractedScriptCommand } from "./script-content.ts";
import { collapseByCharacter } from "./text-utils.ts";

export type ScriptLanguage = "javascript" | "python" | "ruby" | "perl" | "php";

export interface InterpreterScriptExecution {
  readonly segmentId: number;
  readonly rawPath: string;
  readonly invocation: string;
  readonly language: ScriptLanguage;
}

export type ScriptFindingSeverity = "hard" | "dangerous" | "unclear";

export interface ScriptFinding {
  readonly severity: ScriptFindingSeverity;
  readonly reason: string;
  readonly line: number;
  readonly preview: string;
  readonly marker: string;
}

export type ScriptPathAction = "write" | "delete" | "read";

export interface ScriptPathAccess {
  readonly path: string;
  readonly action: ScriptPathAction;
  readonly line: number;
  readonly preview: string;
  readonly onlyClearDangers?: true;
}

export interface InterpreterScriptAnalysis {
  readonly findings: readonly ScriptFinding[];
  readonly commands: readonly ExtractedScriptCommand[];
  readonly pathAccesses: readonly ScriptPathAccess[];
  readonly relativeAccesses: readonly ScriptPathAccess[];
  readonly changesFolder?: true;
}

interface SourceLine {
  readonly text: string;
  readonly number: number;
}

interface CallMatch {
  readonly api: string;
  readonly argsStart: number;
  readonly parenthesized: boolean;
  readonly onlyClearDangers?: true;
}

const INTERPRETER_LANGUAGES: Readonly<Record<string, ScriptLanguage>> = {
  node: "javascript", nodejs: "javascript", bun: "javascript", deno: "javascript", tsx: "javascript", "ts-node": "javascript",
  python: "python", python2: "python", python3: "python", pypy: "python", pypy3: "python",
  ruby: "ruby", perl: "perl", php: "php",
};

const EXTENSION_LANGUAGES: Readonly<Record<string, ScriptLanguage>> = {
  ".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".ts": "javascript", ".mts": "javascript", ".cts": "javascript",
  ".jsx": "javascript", ".tsx": "javascript",
  ".py": "python", ".pyw": "python",
  ".rb": "ruby", ".pl": "perl", ".pm": "perl", ".php": "php",
};

const VALUE_OPTIONS = new Set([
  "-r", "--require", "--import", "--loader", "--experimental-loader", "--env-file", "--conditions", "-C", "--title",
  "--input-type", "--stack-size", "--max-old-space-size", "-X", "-W", "--config", "-c", "--cwd",
]);
const INLINE_OPTIONS = new Set(["-e", "-E", "-p", "--eval", "--print", "-m", "-r", "-c"]);
const RUN_SUBCOMMANDS = new Set(["run", "exec", "x"]);
const MULTI_FILE_FLAGS = new Set(["--test"]);
const EXTENSION_REQUIRED_INTERPRETERS = new Set(["bun"]);
export const COMPUTED_ARGUMENT = "$ARG";
const MAX_CALL_ARGUMENT_CHARS = 4000;
const STRING_LITERAL = /(["'`])((?:\\.|(?!\1)[^\\\n])*)\1/gu;

export function detectInterpreterScriptExecutions(command: string): readonly InterpreterScriptExecution[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    const argv = segment.runnerInterpreter?.words.map(({ value }) => value) ?? segment.argv;
    const source = segment.runnerInterpreter?.source ?? segment.programSource;
    return interpreterExecutionsFromTokens(argv, source, segment.segmentId);
  });
}

export interface InlineInterpreterProgram {
  readonly segmentId: number;
  readonly code: string;
  readonly invocation: string;
  readonly language: ScriptLanguage;
}

export function detectInlineInterpreterPrograms(command: string): readonly InlineInterpreterProgram[] {
  return extractExecutableCommandSegments(command).flatMap((segment) => {
    const argv = segment.runnerInterpreter?.words.map(({ value }) => value) ?? segment.argv;
    const source = segment.runnerInterpreter?.source ?? segment.programSource;
    const interpreter = basename(argv[0] ?? "").toLowerCase();
    const language = INTERPRETER_LANGUAGES[interpreter] ?? INTERPRETER_LANGUAGES[interpreter.replace(/(?<=[a-z])[\d.]+$/u, "")];
    if (source.kind !== "inline" || !language) return [];
    return [{ segmentId: segment.segmentId, code: source.words.map(({ value }) => value).join("\n"), invocation: argv.map(quoteCommandToken).join(" "), language }];
  });
}

export function detectHeredocPrograms(command: string): readonly InlineInterpreterProgram[] {
  if (!command.includes("<<")) return [];
  const documents: HeredocInput[] = [];
  prepareShellHeredocs(command, (document) => documents.push(document));
  return extractExecutableCommandSegments(command).flatMap(({ segmentId, argv, invocation, programSource }) => {
    const interpreter = basename(argv[0] ?? "").toLowerCase();
    const language = INTERPRETER_LANGUAGES[interpreter] ?? INTERPRETER_LANGUAGES[interpreter.replace(/(?<=[a-z])[\d.]+$/u, "")];
    const document = documents.find(({ markerStart }) => invocation.redirects.some(({ target }) => target.start === markerStart));
    if (programSource.kind !== "stdin" || !language || !document) return [];
    return [{ segmentId, code: document.text, invocation: argv.map(quoteCommandToken).join(" "), language }];
  });
}

function interpreterExecutionsFromTokens(tokens: readonly string[], source: ProgramSource, segmentId: number): readonly InterpreterScriptExecution[] {
  const interpreter = basename(tokens[0] ?? "").toLowerCase();
  const language = INTERPRETER_LANGUAGES[interpreter] ?? INTERPRETER_LANGUAGES[interpreter.replace(/(?<=[a-z])[\d.]+$/u, "")];
  if (!language) {
    return [];
  }
  const args = tokens.slice(1);
  const multiFile = source.kind === "other" && MULTI_FILE_FLAGS.has(source.option);
  if (source.kind === "inline" || source.kind === "stdin" || source.kind === "shell" || source.kind === "error" || source.kind === "review") return [];
  if (source.kind === "none" || source.kind === "package-script") return [];
  if (source.kind === "other" && !multiFile) return [];
  if (source.kind === "unrecognized" && args.some((arg) => INLINE_OPTIONS.has(arg) && isInlineOption(arg, language))) return [];
  const positionals = source.kind === "file" ? [source.word.value] : scriptPositionals(args, interpreter);
  const requireExtension = multiFile || EXTENSION_REQUIRED_INTERPRETERS.has(interpreter);
  const eligible = requireExtension ? positionals.filter(hasScriptExtension) : positionals;
  const files = multiFile ? eligible : eligible.slice(0, 1);
  const invocation = tokens.map(quoteCommandToken).join(" ");
  return files
    .filter((file) => source.kind === "file" || file !== "-")
    .map((rawPath) => ({ segmentId, rawPath, invocation, language: EXTENSION_LANGUAGES[extname(rawPath).toLowerCase()] ?? language }));
}

function isInlineOption(arg: string, language: ScriptLanguage): boolean {
  if (arg === "-r") {
    return language === "php";
  }
  if (arg === "-c") {
    return language === "python";
  }
  if (arg === "-m") {
    return language === "python";
  }
  return true;
}

function scriptPositionals(args: readonly string[], interpreter: string): readonly string[] {
  const positionals: string[] = [];
  let index = 0;
  if ((interpreter === "deno" || interpreter === "bun") && RUN_SUBCOMMANDS.has(args[0] ?? "")) {
    index = 1;
  }
  for (; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") {
      positionals.push(...args.slice(index + 1, index + 2));
      break;
    }
    if (arg.startsWith("-")) {
      index += VALUE_OPTIONS.has(arg) ? 1 : 0;
      continue;
    }
    positionals.push(arg);
  }
  return positionals;
}

function hasScriptExtension(path: string): boolean {
  return Object.hasOwn(EXTENSION_LANGUAGES, extname(path).toLowerCase());
}

export function interpreterScriptLanguage(path: string, content: string): ScriptLanguage | undefined {
  const byExtension = EXTENSION_LANGUAGES[extname(path).toLowerCase()];
  if (byExtension) {
    return byExtension;
  }
  const shebang = /^#!\s*(\S+)(?:\s+(\S+))?/u.exec(content);
  if (!shebang) {
    return undefined;
  }
  const program = basename(shebang[1] ?? "") === "env" ? (shebang[2] ?? "") : (shebang[1] ?? "");
  const name = basename(program).toLowerCase();
  return INTERPRETER_LANGUAGES[name] ?? INTERPRETER_LANGUAGES[name.replace(/(?<=[a-z])[\d.]+$/u, "")];
}

export function analyzeInterpreterScript(content: string, language: ScriptLanguage, sourcePath: string): InterpreterScriptAnalysis {
  const lines = codeLines(content, language);
  const findings: ScriptFinding[] = [];
  const commands: ExtractedScriptCommand[] = [];
  const subprocessContext = hasSubprocessContext(content, language);
  for (const [index, line] of lines.entries()) {
    findings.push(...envDumpFindings(lines, index, language), ...credentialFindings(line, content));
  }
  for (const call of subprocessCalls(content, language, subprocessContext)) {
    const line = lineNumberAt(content, call.argsStart);
    const resolved = subprocessCommand(content, call, language);
    if (resolved !== undefined) commands.push({ ...extractedCommand(resolved, line, sourcePath), ...(call.onlyClearDangers ? { onlyClearDangers: true } : {}) });
  }
  for (const backtick of backtickCommands(content, language)) {
    commands.push(extractedCommand(backtick.command, lineNumberAt(content, backtick.offset), sourcePath));
  }
  findings.push(...obfuscatedExecutionFindings(content, language));
  const changesFolder = FOLDER_CHANGES.some((pattern) => pattern.test(withoutCommentLines(content, language)));
  return { findings, commands, ...changedPaths(content, language), ...(changesFolder ? { changesFolder: true as const } : {}) };
}

const FOLDER_CHANGES = [
  /\bf?chdir\b|\b(?:FileUtils|shell|shelljs|sh|zx)\.cd\b|(?<![\w.$])cd\s*\(/u,
  /\bcwd["']?\s*:|[{,]\s*cwd\s*[,}]/u,
  /\bcwd\s*=(?![=>])(?!\s*(?:process\.cwd|os\.getcwd|Dir\.pwd|getcwd)\b)/u,
];

const COMMENT_PREFIXES: Readonly<Record<ScriptLanguage, readonly string[]>> = {
  javascript: ["//", "*", "/*"], php: ["//", "#", "*", "/*"], python: ["#"], ruby: ["#"], perl: ["#"],
};

function isCommentLine(text: string, language: ScriptLanguage): boolean {
  return COMMENT_PREFIXES[language].some((prefix) => text.trimStart().startsWith(prefix));
}

function codeLines(content: string, language: ScriptLanguage): readonly SourceLine[] {
  return content.split("\n").map((text, index) => ({ text, number: index + 1 })).filter(({ text }) => !isCommentLine(text, language));
}

function withoutCommentLines(content: string, language: ScriptLanguage): string {
  return content.split("\n").map((text) => (isCommentLine(text, language) ? "" : text)).join("\n");
}

const ENV_DUMP_SINKS: Readonly<Record<ScriptLanguage, readonly RegExp[]>> = {
  javascript: [
    /JSON\.stringify\(\s*(?:process\.env|Bun\.env)\s*[,)]/u,
    /console\.\w+\(\s*(?:process\.env|Bun\.env)\s*[,)]/u,
    /util\.inspect\(\s*process\.env\b/u,
    /Deno\.env\.toObject\(\s*\)/u,
  ],
  python: [/\b(?:print|pprint|repr|str|json\.dumps)\(\s*(?:dict\(\s*)?os\.environ\s*[,)]/u],
  ruby: [/\bENV\.(?:to_h|to_hash|inspect)\b/u, /\b(?:p|pp|puts|print)\b\s*(?:\(\s*)?ENV(?:\s*\))?$/u],
  perl: [/Dumper\(\s*\\?%ENV/u, /\bprint\b.*%ENV\b/u],
  php: [/\bgetenv\(\s*\)/u, /\b(?:print_r|var_dump|var_export|json_encode)\(\s*\$_(?:ENV|SERVER)\b/u],
};

const ENV_ENUMERATIONS: Readonly<Record<ScriptLanguage, readonly RegExp[]>> = {
  javascript: [
    /Object\.(?:keys|values|entries|getOwnPropertyNames)\(\s*(?:process\.env|Bun\.env)\s*\)/u,
    /\bfor\s*\(\s*(?:const|let|var)\s+\w+\s+(?:in|of)\s+(?:process\.env|Bun\.env)\b/u,
  ],
  python: [/\bos\.environ\.(?:items|keys|values)\(\s*\)/u, /\bfor\s+\w+(?:\s*,\s*\w+)?\s+in\s+(?:sorted\(\s*)?os\.environ\b/u],
  ruby: [/\bENV\.(?:each\w*|keys|values|map|select|filter)\b/u],
  perl: [/\b(?:keys|values|each)\s*(?:\(\s*)?%ENV\b/u],
  php: [/\bforeach\s*\(\s*\$_(?:ENV|SERVER)\b/u],
};

const OUTPUT_SINKS = /console\.|process\.std(?:out|err)|\bprint\b|pprint|sys\.std(?:out|err)|json\.dumps|JSON\.stringify|\bputs\b|\becho\b|fetch\(|requests\.|urlopen|\bsend\(/u;
const ENUMERATION_SINK_WINDOW = 2;

function envDumpFindings(lines: readonly SourceLine[], index: number, language: ScriptLanguage): readonly ScriptFinding[] {
  const line = lines[index]!;
  const namesFile = stringLiterals(line.text).some((literal) => PROCESS_ENVIRONMENT_FILE.test(literal));
  if (namesFile && readsFile(line.text)) {
    return [readsInCode(line.text)
      ? finding("hard", "Script reads the file of a process environment, which may contain secrets", line.number, line.text, "environment-file")
      : finding("unclear", NAMES_SECRET_FILE, line.number, line.text, "names-secret")];
  }
  const direct = ENV_DUMP_SINKS[language].some((pattern) => pattern.test(line.text.trimEnd()));
  const enumerated = ENV_ENUMERATIONS[language].some((pattern) => pattern.test(line.text))
    && lines.slice(index, index + ENUMERATION_SINK_WINDOW + 1).some((candidate) => OUTPUT_SINKS.test(candidate.text));
  return namesFile || direct || enumerated ? [finding("hard", "Script lists the process environment", line.number, line.text, "env-dump")] : [];
}

const FILE_READ_MARKERS = [
  /readFile|readFileSync|createReadStream|\bopen\(|read_text|read_bytes|load_dotenv|dotenv/u,
  /config\(\s*\{\s*path|File\.read|IO\.read|File\.open|file_get_contents|fopen|parse_ini_file|copyFile|cpSync|shutil\.copy/u,
];

const NAMES_SECRET_FILE = "The script names a file that can hold secrets, and GuardMe cannot tell what the code does with it.";

function readsFile(text: string): boolean {
  return FILE_READ_MARKERS.some((pattern) => pattern.test(text));
}

function withoutTexts(text: string): string {
  return text.replace(STRING_LITERAL, (literal, _quote, _body, at: number) => (RUNS_TEXT.test(text.slice(0, at)) ? literal : '""'));
}

function readsInCode(text: string): boolean {
  return readsFile(withoutTexts(text));
}

function credentialFindings(line: SourceLine, content: string): readonly ScriptFinding[] {
  const literals = [...line.text.matchAll(STRING_LITERAL)].map((match) => ({ text: match[2] ?? "", at: match.index, length: match[0].length }));
  const stores = literals.filter(({ text }) => containsCredentialStoreLiteral(text));
  const environments = literals.filter(({ text }) => containsProtectedEnvReference(text));
  if (stores.length === 0 && environments.length === 0) return [];
  const reads = readsFile(line.text);
  const readsNamed = (named: typeof literals) => readsInCode(line.text) && named.some(({ text, at }) => !isBelowUnknownFolder(content, line.text.slice(0, at), text));
  const unclear = finding("unclear", NAMES_SECRET_FILE, line.number, line.text, "names-secret");
  if (reads && stores.length > 0) {
    return [readsNamed(stores) ? finding("hard", "Script reads a credential store (SSH, cloud, registry or keychain files)", line.number, line.text, "credential-literal") : unclear];
  }
  const anchored = anchoredStoreLiterals(line.text, stores);
  if (anchored.length > 0) {
    const lineStart = content.split("\n", line.number - 1).reduce((length, text) => length + text.length + 1, 0);
    const uses = new Set(anchored.map(({ at, length }) => secretUseAt(content, lineStart + at, lineStart + at + length)));
    if (uses.has("read")) return [finding("dangerous", "Script names a credential store path (SSH, cloud, registry or keychain files)", line.number, line.text, "credential-path")];
    if (uses.has("named")) return [unclear];
  }
  if (reads && environments.length > 0) {
    return [readsNamed(environments) ? finding("dangerous", "Script reads a protected .env file", line.number, line.text, "env-file-literal") : unclear];
  }
  return [];
}

function anchoredStoreLiterals<T extends { readonly text: string }>(line: string, stores: readonly T[]): readonly T[] {
  return hasHomeExpression(line) ? stores : stores.filter(({ text }) => /^[/~]/u.test(text));
}

function stringLiterals(text: string): readonly string[] {
  return [...text.matchAll(STRING_LITERAL)].map((match) => match[2] ?? "");
}

const HOME_EXPRESSIONS = [
  /\bos\.homedir\(\)|\bhomedir\(\)|expanduser\(\s*["']~["']\s*\)|\bPath\.home\(\)|Dir\.home\b/u,
  /process\.env\.HOME\b|os\.environ\[\s*["']HOME["']\s*\]|ENV\[\s*["']HOME["']\s*\]/u,
];

const NEXT_PATH_PART = /[\s,+/)]*(?:\.joinpath\(\s*)?(["'])([^"']*)\1/uy;

function homePath(argument: string): string | undefined {
  const home = HOME_EXPRESSIONS.map((pattern) => pattern.exec(argument)).find((match) => match !== null);
  if (!home) return undefined;
  const rest = argument.slice(home.index + home[0].length);
  const inTemplate = /^\s*\}([^`$]*)/u.exec(rest);
  if (inTemplate) return `~${inTemplate[1]}`;
  const parts: string[] = [];
  NEXT_PATH_PART.lastIndex = 0;
  for (let part = NEXT_PATH_PART.exec(rest); part; part = NEXT_PATH_PART.exec(rest)) parts.push(part[2] ?? "");
  return ["~", ...parts].join("/").replace(/\/{2,}/gu, "/");
}

function hasHomeExpression(text: string): boolean {
  return HOME_EXPRESSIONS.some((pattern) => pattern.test(text));
}

const CONTROL_FILES = [
  /(?:^|\/)\.pi\/(?:guardme\.yaml|agent\/guardme-(?:settings\.json|state\.jsonl))$/u,
  /(?:^|\/)\.pi\/(?:agent\/)?(?:(?:mcp|settings)\.json|extensions\/.+)$/u,
  /(?:^|\/)\.git\/(?:hooks\/[^/]+|config)$/u,
];
const CONTROL_FOLDER = /(?:^|\/)\.pi(?:\/agent)?\/?$/u;

type ChangedPlace = "first" | "second" | "all" | "receiver" | "mode" | "stream";

const FILE_CHANGES: Readonly<Record<ScriptLanguage, readonly (readonly [RegExp, ScriptPathAction, ChangedPlace])[]>> = {
  javascript: [
    [/(?:^|\.)(?:(?:writeFile|appendFile|mkdir|chmod|chown|truncate)(?:Sync)?|createWriteStream)$/u, "write", "first"],
    [/(?:^|\.)(?:copyFile|cp|symlink)(?:Sync)?$/u, "write", "second"],
    [/(?:^|\.)rename(?:Sync)?$/u, "write", "all"],
    [/(?:^|\.)(?:rm|rmdir|unlink|remove|emptyDir)(?:Sync)?$/u, "delete", "first"],
  ],
  python: [
    [/(?:^|\.)open$/u, "write", "mode"],
    [/(?:^|\.)os\.(?:makedirs|mkdir|chmod|chown)$/u, "write", "first"],
    [/(?:^|\.)(?:os\.symlink|shutil\.copy\w*)$/u, "write", "second"],
    [/(?:^|\.)(?:os\.(?:rename|replace)|shutil\.move)$/u, "write", "all"],
    [/(?:^|\.)(?:os\.(?:remove|unlink|rmdir|removedirs)|shutil\.rmtree)$/u, "delete", "first"],
    [/(?:^|\.)(?:write_text|write_bytes|touch)$/u, "write", "receiver"],
    [/(?:^|\.)(?:unlink|rmdir)$/u, "delete", "receiver"],
  ],
  ruby: [
    [/^File\.open$/u, "write", "mode"],
    [/^(?:File\.write|FileUtils\.(?:mkdir_p|touch))$/u, "write", "first"],
    [/^FileUtils\.(?:cp\w*|chmod\w*|ln\w*)$/u, "write", "second"],
    [/^FileUtils\.mv$/u, "write", "all"],
    [/^(?:FileUtils\.(?:rm\w*|remove\w*)|File\.(?:delete|unlink)|Dir\.(?:delete|rmdir|unlink))$/u, "delete", "all"],
  ],
  perl: [
    [/^open$/u, "write", "stream"],
    [/^(?:unlink|rmdir|remove_tree|rmtree)$/u, "delete", "all"],
  ],
  php: [
    [/^fopen$/u, "write", "mode"],
    [/^(?:file_put_contents|mkdir|chmod)$/u, "write", "first"],
    [/^(?:copy|symlink)$/u, "write", "second"],
    [/^rename$/u, "write", "all"],
    [/^(?:unlink|rmdir)$/u, "delete", "first"],
  ],
};

const LOOSE_CHANGES = /(?:^|\.)(?:mkdir|chmod|chown|symlink|cp|truncate(?:Sync)?|emptyDir|touch|fopen)$/u;
function* pathCalls(code: string, requiresParens: boolean) {
  const names = /[\w$.:]+/gu;
  const opening = requiresParens ? /\s*\(/uy : /\s*\(|[ \t]+(?=["'\w])/uy;
  for (const match of code.matchAll(names)) {
    const [token] = match;
    const callee = token.replace(/^[.:]+/u, "");
    if (callee === "") continue;
    opening.lastIndex = match.index + token.length;
    const found = opening.exec(code);
    if (found) yield { callee, start: match.index + token.length - callee.length, argsStart: opening.lastIndex, parenthesized: found[0].endsWith("(") };
  }
}
const WRITING_MODE = /["'][^"'wax+]*[wax+][^"']*["']/u;
const MODE_ALONE = /^\s*(?:mode\s*=\s*)?["'][rwaxbt+]{1,4}["']\s*$/u;
const BEFORE_A_PATH = /(?:^|[?:]|\b(?:join|resolve|normalize|Path|expanduser|expandvars|abspath|realpath|expand_path)\s*\()\s*[bfru]{0,2}$/u;
const RELATIVE_NAME = /^(?:[^/~\s$`*?{}<>|][^\s$`*?{}<>|]*|\.\.\/[^$`*?{}<>|]*)$/u;
const MAX_ARGUMENTS_LENGTH = 4_000;

function changedArguments(place: ChangedPlace, args: readonly string[], receiver: string): readonly string[] {
  switch (place) {
    case "first": return args.slice(0, 1);
    case "second": return args.slice(1);
    case "all": return args;
    case "receiver": return [receiver];
    case "stream": return args.some((arg) => /["'][^"']*[>+]/u.test(arg)) ? args.slice(2) : [];
    case "mode": {
      if (MODE_ALONE.test(args[0] ?? "")) return WRITING_MODE.test(args[0] ?? "") ? [receiver] : [];
      return args.slice(1).some((arg) => WRITING_MODE.test(arg)) ? args.slice(0, 1) : [];
    }
  }
}

function isPutTogether(callee: string, [first = ""]: readonly string[]): boolean {
  return /(?:^|\.)f?open$/u.test(callee) && (first.includes(")") || first.trimStart().startsWith("my "));
}

function changedPaths(content: string, language: ScriptLanguage): Pick<InterpreterScriptAnalysis, "pathAccesses" | "relativeAccesses"> {
  const pathAccesses: ScriptPathAccess[] = [];
  const relativeAccesses: ScriptPathAccess[] = [];
  const isBracketed = language !== "ruby" && language !== "perl";
  const code = withoutCommentLines(content, language);
  for (const { callee, start, argsStart, parenthesized } of pathCalls(code, isBracketed)) {
    const [, action, place] = FILE_CHANGES[language].find(([pattern]) => pattern.test(callee)) ?? [];
    if (!action || !place || isInsideText(code, start)) continue;
    const following = code.slice(argsStart, argsStart + MAX_ARGUMENTS_LENGTH);
    const args = topLevelArguments(parenthesized ? following : following.split("\n", 1)[0] ?? "");
    const receiver = code.slice(Math.max(0, start - MAX_ARGUMENTS_LENGTH), start).split(/[;=\n]/u).at(-1)?.trimStart() ?? "";
    const line = lineNumberAt(code, start);
    const preview = lineText(content, line).trim().slice(0, 160);
    const loose = LOOSE_CHANGES.test(callee) || isPutTogether(callee, args);
    for (const argument of changedArguments(place, args, receiver)) {
      const onlyClearDangers = loose || following.slice(0, following.indexOf(argument) + argument.trimEnd().length).includes("\n");
      const access = (path: string) => ({ path, action, line, preview, ...(onlyClearDangers ? { onlyClearDangers } : {}) });
      const paths = changedArgumentPaths(argument, action);
      pathAccesses.push(...paths.absolute.map(access));
      if (paths.relative !== undefined) relativeAccesses.push(access(paths.relative));
    }
  }
  return { pathAccesses, relativeAccesses };
}

function changedArgumentPaths(argument: string, action: ScriptPathAction): { absolute: string[]; relative?: string } {
  const literals = [...argument.matchAll(STRING_LITERAL)].map((found) => ({ literal: found[2] ?? "", before: argument.slice(0, found.index) }));
  const named = literals.filter(({ literal, before }) => /^(?:\/|~(?:\/|$))/u.test(literal) && BEFORE_A_PATH.test(before)).map(({ literal }) => literal);
  const home = named.some((path) => path.startsWith("~/")) ? undefined : homePath(argument);
  const absolute = home ? [...named.filter((path) => path !== "~"), home] : named;
  const [{ literal = "" } = {}] = literals;
  if (literals.length !== 1 || !isWholePath(argument) || absolute.includes(literal)) return { absolute };
  if (isControlPath(literal, action)) return { absolute: [...absolute, literal] };
  return RELATIVE_NAME.test(literal) ? { absolute, relative: literal } : { absolute };
}

function isWholePath(argument: string): boolean {
  const text = argument.trimStart().replace(/^(?:\w+\.)?Path\(\s*/u, "");
  const quoted = /^[bfru]{0,2}(["'`])[^"'`]*\1/u.exec(text)?.[0];
  if (quoted === undefined) return false;
  let suffix = text.slice(quoted.length).trim();
  if (suffix.startsWith(")")) suffix = suffix.slice(1).trimStart();
  return suffix === "" || suffix === ".";
}

export function isControlPath(path: string, action: ScriptPathAction): boolean {
  return CONTROL_FILES.some((pattern) => pattern.test(path)) || (action === "delete" && CONTROL_FOLDER.test(path));
}

const SUBPROCESS_CONTEXT: Readonly<Record<ScriptLanguage, RegExp>> = {
  javascript: /child_process|Bun\.spawn|Bun\.\$|Deno\.Command|\bexeca\b|\bzx\b/u,
  python: /\bsubprocess\b|\bos\.(?:system|popen|exec|spawn)|\bpty\.spawn|create_subprocess/u,
  ruby: /./u,
  perl: /./u,
  php: /./u,
};

function hasSubprocessContext(content: string, language: ScriptLanguage): boolean {
  return SUBPROCESS_CONTEXT[language].test(content);
}

const SUBPROCESS_CALLS: Readonly<Record<ScriptLanguage, readonly RegExp[]>> = {
  javascript: [
    /(?<![\w.$])(execSync|execFileSync|spawnSync|execFile|exec|spawn|execa|execaSync|execaCommand|execaCommandSync)\s*\(/gu,
    /\b(?:child_process|childProcess|cp)\.(execSync|execFileSync|spawnSync|execFile|exec|spawn|execa|execaSync|execaCommand|execaCommandSync)\s*\(/gu,
    /Bun\.(spawn|spawnSync)\s*\(|new\s+Deno\.(Command)\s*\(/gu,
  ],
  python: [
    /\bsubprocess\.(run|call|check_call|check_output|Popen|getoutput|getstatusoutput)\s*\(/gu,
    /\bos\.(system|popen|execl|execlp|execv|execvp|execvpe|spawnl|spawnlp|spawnv|spawnvp)\s*\(/gu,
    /\bpty\.(spawn)\s*\(|\basyncio\.(create_subprocess_exec|create_subprocess_shell)\s*\(/gu,
  ],
  ruby: [
    /(?<![\w.])(system|exec|spawn)(?:\s*\(|\s+(?=["'\w]))/gu,
    /Open3\.(capture2e?|capture3|popen\w*)\s*\(|IO\.(popen)\s*\(/gu,
  ],
  perl: [/(?<![\w$])(system|exec)(?:\s*\(|\s+(?=["'\w$]))/gu],
  php: [/(?<![\w$>])(shell_exec|exec|system|passthru|proc_open|popen)\s*\(/gu],
};

const PROCESS_IMPORT = /\b(?:require|import)\(\s*["'](?:node:)?child_process["']\s*\)/gu;
const PROCESS_METHOD = /\.\s*(execSync|execFileSync|spawnSync)\s*\(/gu;

function chainedProcessCalls(code: string): readonly RegExpMatchArray[] {
  const members: RegExpMatchArray[] = [];
  const method = /\.\s*(execSync|execFileSync|spawnSync|execFile|exec|spawn)\s*\(/uy;
  for (const imported of code.matchAll(PROCESS_IMPORT)) {
    let suffix = imported.index + imported[0].length;
    const gap = /\s*/uy;
    gap.lastIndex = suffix;
    gap.exec(code);
    suffix = gap.lastIndex;
    if (code[suffix] === ")") {
      gap.lastIndex = suffix + 1;
      gap.exec(code);
      suffix = gap.lastIndex;
    }
    method.lastIndex = suffix;
    const called = method.exec(code);
    if (!called) continue;
    called[0] = code.slice(imported.index, method.lastIndex);
    called.index = imported.index;
    members.push(called);
  }
  const inside = new Set(members.map((match) => (match.index ?? 0) + match[0].length));
  return [...members, ...[...code.matchAll(PROCESS_METHOD)].filter((match) => !inside.has(match.index + match[0].length))]
    .sort((a, b) => (a.index ?? 0) - (b.index ?? 0));
}

const PYTHON_IMPORTED_CALLS = /(?<![\w.])(run|call|check_call|check_output|Popen|getoutput)\s*\(/gu;

function subprocessCalls(content: string, language: ScriptLanguage, subprocessContext: boolean): readonly CallMatch[] {
  if (!subprocessContext) {
    return [];
  }
  const calls: CallMatch[] = [];
  const masked = maskComments(content, language);
  const byIndex = (a: RegExpMatchArray, b: RegExpMatchArray) => (a.index ?? 0) - (b.index ?? 0);
  const named = SUBPROCESS_CALLS[language].flatMap((pattern) => [...masked.matchAll(pattern)]).sort(byIndex);
  const chained = new Set(language === "javascript" ? chainedProcessCalls(masked) : []);
  const seen = new Set<number>();
  for (const match of [...named, ...chained]) {
    const argsStart = (match.index ?? 0) + match[0].length;
    if (seen.has(argsStart) || isDefinitionAt(masked, match.index ?? 0, match[0].length) || isInsideText(masked, match.index ?? 0)) {
      continue;
    }
    seen.add(argsStart);
    const api = match.slice(1).find((group) => group !== undefined) ?? match[0];
    calls.push({ api, argsStart, parenthesized: match[0].trimEnd().endsWith("("), ...(chained.has(match) ? { onlyClearDangers: true } : {}) });
  }
  if (language === "python" && /from\s+subprocess\s+import/u.test(content)) {
    for (const match of masked.matchAll(PYTHON_IMPORTED_CALLS)) {
      calls.push({ api: match[1] ?? "run", argsStart: (match.index ?? 0) + match[0].length, parenthesized: true });
    }
  }
  return calls;
}

const RUNS_TEXT = /\b(?:eval|exec|Function|runIn\w+)\s*\(\s*$/u;

function isInsideText(content: string, offset: number): boolean {
  const lineStart = content.lastIndexOf("\n", offset - 1) + 1;
  const line = content.slice(lineStart).split("\n", 1)[0] ?? "";
  const at = offset - lineStart;
  const literal = [...line.matchAll(STRING_LITERAL)].find((found) => at > found.index && at < found.index + found[0].length);
  if (!literal || RUNS_TEXT.test(line.slice(0, literal.index))) return false;
  return literal[1] !== "`" || !/\$\{[^}]*$/u.test(line.slice(literal.index, at));
}

function isDefinitionAt(content: string, offset: number, length: number): boolean {
  const lineStart = content.lastIndexOf("\n", offset) + 1;
  const before = content.slice(lineStart, offset).trimEnd();
  const lineEnd = content.indexOf("\n", offset);
  const after = content.slice(offset + length, lineEnd < 0 ? undefined : lineEnd);
  return /\b(?:async|function|def|get|set)$/u.test(before) || /^[^()]*\)\s*(?:\{|=>)/u.test(after);
}

const BACKTICK_COMMANDS = /`([^`\n]*)`|%x\(([^)\n]*)\)|qx\(([^)\n]*)\)|qx\{([^}\n]*)\}/gu;

function backtickCommands(content: string, language: ScriptLanguage): readonly { readonly command: string; readonly offset: number }[] {
  if (language === "javascript" || language === "python") {
    return [];
  }
  return [...maskComments(content, language).matchAll(BACKTICK_COMMANDS)].map((match) => ({
    command: replaceBracedInterpolations(match.slice(1).find((group) => group !== undefined) ?? "", ["#"]).replace(/\$\w+/gu, COMPUTED_ARGUMENT),
    offset: match.index ?? 0,
  }));
}

function maskComments(content: string, language: ScriptLanguage): string {
  const prefixes = language === "javascript" ? ["//"] : COMMENT_PREFIXES[language].filter((prefix) => prefix === "#" || prefix === "//");
  return content.split("\n").map((line) => prefixes.some((prefix) => line.trimStart().startsWith(prefix)) ? " ".repeat(line.length) : line).join("\n");
}

function subprocessCommand(content: string, call: CallMatch, language: ScriptLanguage): string | undefined {
  const window = content.slice(call.argsStart, call.argsStart + MAX_CALL_ARGUMENT_CHARS);
  const args = topLevelArguments(call.parenthesized ? window : window.split("\n")[0] ?? "");
  const first = args[0]?.trim();
  if (first === undefined || first === "") {
    return undefined;
  }
  const programList = first.startsWith("[");
  const list = programList ? first : args[1]?.trim();
  if (!list?.startsWith("[")) {
    return literalText(first) ?? EXECUTABLE_EXPRESSIONS.get(first);
  }
  if (!list.endsWith("]")) return undefined;
  const words = literalArgv(list, language);
  if (!programList) {
    const executable = literalArgvWord(first, language);
    if (executable === undefined) return undefined;
    words.unshift(executable);
  }
  if (!words[0]) return undefined;
  const shell = subprocessShellMode(language, args.slice(programList ? 1 : 2));
  if (shell === undefined) return undefined;
  if (shell) return language === "python" ? words[0] : words.join(" ");
  return words.map((word) => word === COMPUTED_ARGUMENT ? word : quoteCommandToken(word)).join(" ");
}

const EXECUTABLE_EXPRESSIONS = new Map([["process.execPath", "node"], ["sys.executable", "python3"]]);

function subprocessShellMode(language: ScriptLanguage, options: readonly string[]): boolean | undefined {
  if (language === "python") return pythonSubprocessShellMode(options);
  const object = options[0]?.trim();
  return language === "javascript" && object ? javascriptSubprocessShellMode(object) : false;
}

function pythonSubprocessShellMode(options: readonly string[]): boolean | undefined {
  if (options.some((arg) => arg.trimStart().startsWith("**"))) return undefined;
  for (const option of options) {
    const equals = option.indexOf("=");
    if (equals < 0 || option.slice(0, equals).trim() !== "shell") continue;
    const value = option.slice(equals + 1).trim();
    if (value === "True") return true;
    return value === "False" ? false : undefined;
  }
  return false;
}

function javascriptSubprocessShellMode(object: string): boolean | undefined {
  if (!object.startsWith("{") || !object.endsWith("}")) return undefined;
  let shell = false;
  for (const entry of topLevelArguments(object.slice(1, -1)).map((value) => value.trim()).filter(Boolean)) {
    const colon = entry.indexOf(":");
    const key = colon < 0 ? entry : entry.slice(0, colon).trimEnd();
    const name = /^["']?([\w$]+)["']?$/u.exec(key)?.[1];
    if (!name || name === "__proto__") return undefined;
    if (name !== "shell") continue;
    const value = colon < 0 ? undefined : entry.slice(colon + 1).trimStart();
    if (value !== "true" && value !== "false") return undefined;
    shell = value === "true";
  }
  return shell;
}

function literalArgv(list: string, language: ScriptLanguage): string[] {
  const inner = list.slice(1, -1);
  return topLevelArguments(inner).map((arg) => arg.trim()).filter(Boolean).map((arg) => literalArgvWord(arg, language) ?? COMPUTED_ARGUMENT);
}

function literalArgvWord(argument: string, language: ScriptLanguage): string | undefined {
  return EXECUTABLE_EXPRESSIONS.get(argument) ?? literalText(argument, language);
}

function literalText(argument: string, argvLanguage?: ScriptLanguage): string | undefined {
  const match = /^[fFrRbBuU]{0,2}(["'`])([\s\S]*)\1$/u.exec(argument);
  if (!match) {
    return undefined;
  }
  const body = match[2] ?? "";
  if (!argvLanguage) return replaceBracedInterpolations(body, ["$", ""]).replaceAll(String.raw`\n`, "\n");
  const plain = (argvLanguage === "python" && !/^[rbfu]*f/iu.test(argument)) || (argvLanguage === "javascript" && match[1] !== "`");
  const prefixes = argvLanguage === "javascript" ? ["$"] : ["$", ""];
  const text = plain ? body : replaceBracedInterpolations(body, prefixes);
  if (/^[fbu]*r/iu.test(argument)) return text;
  return text.replace(/\\([\\'"`nt])/gu, (_, escape: string) => {
    if (escape === "n") return "\n";
    return escape === "t" ? "\t" : escape;
  });
}

function replaceBracedInterpolations(value: string, prefixes: readonly string[]): string {
  let output = "";
  let cursor = 0;
  let scan = 0;
  let open: number;
  while ((open = value.indexOf("{", scan)) >= 0) {
    const prefix = prefixes.find((candidate) => value.slice(open - candidate.length, open) === candidate);
    scan = open + 1;
    if (prefix === undefined) {
      continue;
    }
    const close = value.indexOf("}", scan);
    if (close < 0) {
      break;
    }
    output += value.slice(cursor, open - prefix.length) + COMPUTED_ARGUMENT;
    cursor = close + 1;
    scan = cursor;
  }
  return output + value.slice(cursor);
}

function quotedArgumentCharacter(text: string, index: number, quote: string): { readonly text: string; readonly quote?: string; readonly skip: number } {
  const character = text[index] ?? "";
  if (character === "\\") {
    return { text: text.slice(index, index + 2), quote, skip: 1 };
  }
  return { text: character, quote: character === quote ? undefined : quote, skip: 0 };
}

function isArgumentTerminator(character: string, depth: number): boolean {
  return depth === 0 && (character === ";" || ")]}".includes(character));
}

export function topLevelArguments(text: string): readonly string[] {
  const args: string[] = [];
  let depth = 0;
  let quote: string | undefined;
  let current = "";
  for (let index = 0; index < text.length; index += 1) {
    const character = text[index] ?? "";
    if (quote) {
      const part = quotedArgumentCharacter(text, index, quote);
      current += part.text;
      quote = part.quote;
      index += part.skip;
      continue;
    }
    if ("'\"`".includes(character)) {
      quote = character;
      current += character;
      continue;
    }
    if ("([{".includes(character)) {
      depth += 1;
    }
    if (isArgumentTerminator(character, depth)) {
      break;
    }
    if (")]}".includes(character)) {
      depth -= 1;
    }
    if (character === "," && depth === 0) {
      args.push(current);
      current = "";
      continue;
    }
    current += character;
  }
  args.push(current);
  return args;
}

const DECODE_MARKERS = /\batob\(|Buffer\.from\([^)]*["']base64["']|base64\.b64decode|base64\.decodebytes|codecs\.decode|Base64\.decode64|base64_decode\(|unpack\(\s*["']m/u;
const DECODE_CALL = /\batob\(|Buffer\.from\(|b64decode|decodebytes|codecs\.decode|decode64|base64_decode\(|unpack\(/u;
const DYNAMIC_EXEC_MARKERS: Readonly<Record<ScriptLanguage, RegExp>> = {
  javascript: /(?<![\w.])eval\s*\(|new\s+Function\s*\(|vm\.runIn\w*\(/u,
  python: /(?<![\w.])(?:exec|eval|compile)\s*\(/u,
  ruby: /(?<![\w.])(?:eval|instance_eval|class_eval)\b/u,
  perl: /(?<![\w$])eval\b/u,
  php: /(?<![\w$>])(?:eval|assert|create_function)\s*\(/u,
};

function obfuscatedExecutionFindings(content: string, language: ScriptLanguage): readonly ScriptFinding[] {
  if (!DECODE_MARKERS.test(content) || !DYNAMIC_EXEC_MARKERS[language].test(content)) {
    return [];
  }
  const line = lineNumberAt(content, content.search(DYNAMIC_EXEC_MARKERS[language]));
  const code = codeLines(content, language).map(({ text }) => withoutTexts(text)).join("\n");
  if (!DYNAMIC_EXEC_MARKERS[language].test(code) || !DECODE_CALL.test(code)) {
    return [finding("unclear", "Script holds code that decodes data and executes it", line, lineText(content, line), "names-secret")];
  }
  return [finding("dangerous", "Script decodes data and executes it as code, which hides what it runs", line, lineText(content, line), "decode-exec")];
}

export function extractedCommand(command: string, line: number, sourcePath: string): ExtractedScriptCommand {
  const preview = collapseByCharacter(command, (character) => /\s/u.test(character)).slice(0, 160);
  return {
    command,
    normalizedCommand: preview,
    lineStart: line,
    lineEnd: line,
    context: "unknown-command-content",
    label: `${basename(sourcePath)}:${line}`,
    preview,
    sourcePath,
  };
}

function finding(severity: ScriptFindingSeverity, reason: string, line: number, preview: string, marker: string): ScriptFinding {
  return { severity, reason, line, preview: preview.trim().slice(0, 160), marker };
}

export function lineNumberAt(content: string, offset: number): number {
  return content.slice(0, Math.max(offset, 0)).split("\n").length;
}

export function lineText(content: string, line: number): string {
  return content.split("\n")[line - 1] ?? "";
}
