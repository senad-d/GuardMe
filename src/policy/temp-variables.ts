import { isAbsolute, join, normalize } from "node:path";

import { tokenizeShellCommand } from "./commands.ts";
import { prepareShellHeredocs } from "./heredocs.ts";

interface Span {
  readonly start: number;
  readonly end: number;
}

interface PathAssignment {
  readonly value: string;
  readonly position: number;
}

interface ScanState {
  singleQuoted: boolean;
  doubleQuoted: boolean;
  trapQuoted: boolean;
}

export interface MktempVariableEnvironment {
  readonly TMPDIR?: string;
}

const SAFE_PATH_VALUE = /^\/[\w@%+=:,./-]*$/u;
const SUBSTITUTION_ASSIGNMENT_TOKEN = /^([A-Za-z_]\w*)=\$\((.*)\)$/su;
const LITERAL_ASSIGNMENT_TOKEN = /^([A-Za-z_]\w*)=(\/.*)$/su;
const MKTEMP_VALUE_START = String.raw`"?\$\(\s*mktemp\b`;
const LITERAL_VALUE_START = `["']?/`;
const FOLDER_ASSIGNMENT_TOKEN = /^([A-Za-z_]\w*)=((?:\$PWD|\$\{PWD\}|[\w.][\w@%+,.-]*)(?:\/[\w@%+=:,.-]+)*)$/u;
const FOLDER_VALUE_START = String.raw`["']?[$\w.]`;
const MAX_PASSES = 3;
const TMPDIR_PREFIX = /^(?:\$\{TMPDIR(?::-([^}]*))?\}|\$TMPDIR(?!\w))/u;
const PWD_PREFIX = /^(?:\$\{PWD\}|\$PWD(?!\w))/u;
const KEYWORD_OPENERS = new Set(["if", "for", "while", "until", "case", "select"]);
const KEYWORD_CLOSERS = new Set(["fi", "done", "esac"]);
const COMMAND_POSITION_PREVIOUS = new Set([";", "&&", "||", "|", "&", "(", "{", "then", "do", "else", "elif", "!"]);
const DIRECTORY_CHANGE_COMMANDS = new Set(["cd", "pushd", "popd"]);
const MKTEMP_FLAGS = new Set(["d", "q", "u"]);
const MKTEMP_LONG_FLAGS = new Set(["--directory", "--quiet", "--dry-run"]);
const TRAP_PREFIX = /(^|[\s;&|(])trap\s+$/u;

export function expandAssignedPathVariables(command: string, environment: MktempVariableEnvironment, cwd: string): string {
  let expanded = command;
  for (let pass = 0; pass < MAX_PASSES; pass += 1) {
    const next = expandAssignedPathVariablesOnce(expanded, environment, cwd);
    if (next === expanded) {
      break;
    }
    expanded = next;
  }
  return expanded;
}

export function mktempFolders(command: string, environment: MktempVariableEnvironment, cwd: string): readonly string[] {
  if (!command.includes("mktemp")) return [];
  const tokens = tokenizeShellCommand(prepareShellHeredocs(command).command);
  const changed = firstDirectoryChange(tokens);
  return tokens.flatMap((_token, index) => {
    const changesDirectory = changed < index;
    const made = readMktempAssignment(tokens, index);
    const isFolder = made?.args.some((arg) => arg === "--directory" || /^-[a-z]*d/u.test(arg)) === true;
    const value = made && isFolder ? mktempValue(made.args, environment, cwd, changesDirectory) : undefined;
    return value === undefined ? [] : [value];
  });
}

const TEXT_ASSIGNMENT_TOKEN = /^([A-Za-z_]\w*)=([\w@%+:,./-]+)$/u;
const DECLARING_WORDS: ReadonlySet<string> = new Set(["export", "readonly", "declare", "local", "typeset"]);

export function assignedTexts(command: string): ReadonlyMap<string, PathAssignment> {
  const found = new Map<string, PathAssignment>();
  if (!command.includes("=")) return found;
  const heredocs = prepareShellHeredocs(command);
  if (heredocs.error) return found;
  const visible = blankSpans(command, heredocs.bodies ?? []);
  const tokens = tokenizeShellCommand(heredocs.command);
  let depth = 0;
  for (let index = 0; index < tokens.length; index += 1) {
    depth += depthChange(tokens, index);
    const [, name = "", value = ""] = TEXT_ASSIGNMENT_TOKEN.exec(tokens[index] ?? "") ?? [];
    const declared = DECLARING_WORDS.has(tokens[index - 1] ?? "") && isUnconditionalStart(tokens, index - 1);
    if (name === "" || depth !== 0 || !(isUnconditionalStart(tokens, index) || declared) || !followsWithSeparator(tokens, index + 1) || !isSingleAssignment(tokens, name)) continue;
    const position = assignmentPosition(visible, name, String.raw`["']?[\w@%+:,./-]`);
    if (position !== undefined) found.set(name, { value, position });
  }
  return found;
}

function expandAssignedPathVariablesOnce(command: string, environment: MktempVariableEnvironment, cwd: string): string {
  if (!command.includes("$")) {
    return command;
  }
  const heredocs = prepareShellHeredocs(command);
  if (heredocs.error) {
    return command;
  }
  const bodies = heredocs.bodies ?? [];
  const visible = blankSpans(command, bodies);
  const assignments = findPathAssignments(heredocs.command, visible, environment, cwd);
  return assignments.size === 0 ? command : substituteAssignedVariables(command, assignments, bodies);
}

function blankSpans(command: string, spans: readonly Span[]): string {
  let output = command;
  for (const span of spans) {
    const blank = output.slice(span.start, span.end).replace(/[^\n]/gu, " ");
    output = output.slice(0, span.start) + blank + output.slice(span.end);
  }
  return output;
}

function findPathAssignments(
  analysisCommand: string,
  visible: string,
  environment: MktempVariableEnvironment,
  cwd: string,
): Map<string, PathAssignment> {
  const tokens = tokenizeShellCommand(analysisCommand);
  const changed = firstDirectoryChange(tokens);
  const candidates = new Map<string, { readonly value: string; readonly valueStart: string }>();
  let depth = 0;
  for (let index = 0; index < tokens.length; index += 1) {
    depth += depthChange(tokens, index);
    if (depth !== 0 || !isUnconditionalStart(tokens, index)) {
      continue;
    }
    addPathCandidates(candidates, tokens, index, environment, cwd, changed < index);
  }

  const assignments = new Map<string, PathAssignment>();
  for (const [name, candidate] of candidates) {
    const position = assignmentPosition(visible, name, candidate.valueStart);
    if (position !== undefined && isSingleAssignment(tokens, name)) {
      assignments.set(name, { value: candidate.value, position });
    }
  }
  return assignments;
}

function addPathCandidates(
  candidates: Map<string, { readonly value: string; readonly valueStart: string }>, tokens: readonly string[], index: number,
  environment: MktempVariableEnvironment, cwd: string, changesDirectory: boolean,
): void {
  const candidate = readMktempAssignment(tokens, index);
  const value = candidate ? mktempValue(candidate.args, environment, cwd, changesDirectory) : undefined;
  if (candidate && value) candidates.set(candidate.name, { value, valueStart: MKTEMP_VALUE_START });
  const literal = readLiteralAssignment(tokens, index);
  if (literal) {
    candidates.set(literal.name, { value: literal.value, valueStart: LITERAL_VALUE_START });
    return;
  }
  if (changesDirectory) return;
  const folder = readFolderAssignment(tokens, index, cwd);
  if (folder) candidates.set(folder.name, { value: folder.value, valueStart: FOLDER_VALUE_START });
}

function isCommandPosition(tokens: readonly string[], index: number): boolean {
  const previous = tokens[index - 1];
  return previous === undefined || COMMAND_POSITION_PREVIOUS.has(previous);
}

function isUnconditionalStart(tokens: readonly string[], index: number): boolean {
  const previous = tokens[index - 1];
  return previous === undefined || previous === ";";
}

function depthChange(tokens: readonly string[], index: number): number {
  const token = tokens[index] ?? "";
  if (token === "(") {
    return 1;
  }
  if (token === ")") {
    return -1;
  }
  if (!isCommandPosition(tokens, index)) {
    return 0;
  }
  if (token === "{" || KEYWORD_OPENERS.has(token)) {
    return 1;
  }
  return token === "}" || KEYWORD_CLOSERS.has(token) ? -1 : 0;
}

function readMktempAssignment(tokens: readonly string[], index: number): { readonly name: string; readonly args: readonly string[] } | undefined {
  const substitution = SUBSTITUTION_ASSIGNMENT_TOKEN.exec(tokens[index] ?? "");
  if (!substitution) {
    return undefined;
  }
  const inner = tokenizeShellCommand(substitution[2] ?? "");
  return inner[0] === "mktemp" && followsWithSeparator(tokens, index + 1)
    ? { name: substitution[1] ?? "", args: inner.slice(1) }
    : undefined;
}

function readLiteralAssignment(tokens: readonly string[], index: number): { readonly name: string; readonly value: string } | undefined {
  const match = LITERAL_ASSIGNMENT_TOKEN.exec(tokens[index] ?? "");
  const value = match ? safePath(match[2] ?? "") : undefined;
  if (!match || !value || value.split("/").includes("..") || !followsWithSeparator(tokens, index + 1)) {
    return undefined;
  }
  return { name: match[1] ?? "", value };
}

function firstDirectoryChange(tokens: readonly string[]): number {
  const index = tokens.findIndex((token, at) => DIRECTORY_CHANGE_COMMANDS.has(token) && isCommandPosition(tokens, at));
  return index < 0 ? Infinity : index;
}

function readFolderAssignment(tokens: readonly string[], index: number, cwd: string): { readonly name: string; readonly value: string } | undefined {
  const [, name = "", text = ""] = FOLDER_ASSIGNMENT_TOKEN.exec(tokens[index] ?? "") ?? [];
  if (name === "" || text.split("/").includes("..") || !followsWithSeparator(tokens, index + 1)) return undefined;
  const isEntered = tokens.some((token, at) => (token === `$${name}` || token === `\${${name}}` || token.startsWith(`$${name}/`) || token.startsWith(`\${${name}}/`)) && tokens[at - 1] === "cd");
  if (!isEntered) return undefined;
  const value = PWD_PREFIX.test(text) ? safePath(text.replace(PWD_PREFIX, cwd)) : text;
  return value === undefined ? undefined : { name, value };
}

function followsWithSeparator(tokens: readonly string[], index: number): boolean {
  const next = tokens[index];
  return next === undefined || next === ";" || next === "&&";
}

function isSingleAssignment(tokens: readonly string[], name: string): boolean {
  let assignments = 0;
  for (const token of tokens) {
    if (token === name || token.startsWith(`${name}+=`)) {
      return false;
    }
    if (token.startsWith(`${name}=`)) {
      assignments += 1;
    }
  }
  return assignments === 1;
}

function assignmentPosition(visible: string, name: string, valueStart: string): number | undefined {
  const match = new RegExp(String.raw`(^|[\s;])${name}=${valueStart}`, "u").exec(visible);
  return match ? match.index + (match[1]?.length ?? 0) : undefined;
}

function mktempValue(args: readonly string[], environment: MktempVariableEnvironment, cwd: string, changesDirectory: boolean): string | undefined {
  const tmpdir = resolveTmpdir(environment);
  let directory: string | undefined;
  let template: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "-p") {
      directory = args[index + 1];
      index += 1;
    } else if (arg === "--tmpdir") {
      directory = tmpdir ?? "";
    } else if (arg.startsWith("--tmpdir=")) {
      directory = arg.slice("--tmpdir=".length);
    } else if (arg.startsWith("-")) {
      if (!isKnownMktempFlag(arg)) return undefined;
    } else if (template === undefined) {
      template = arg;
    } else {
      return undefined;
    }
  }
  return mktempPath(directory, template, tmpdir, cwd, changesDirectory);
}

function isKnownMktempFlag(arg: string): boolean {
  if (arg.startsWith("--")) {
    return MKTEMP_LONG_FLAGS.has(arg);
  }
  if (arg.length <= 1) {
    return false;
  }
  for (const flag of arg.slice(1)) {
    if (!MKTEMP_FLAGS.has(flag)) {
      return false;
    }
  }
  return true;
}

function mktempPath(
  directory: string | undefined,
  template: string | undefined,
  tmpdir: string | undefined,
  cwd: string,
  changesDirectory: boolean,
): string | undefined {
  const resolvedDirectory = directory === undefined ? undefined : resolveTmpdirPrefix(directory, tmpdir);
  if (template === undefined) {
    const base = resolvedDirectory ?? tmpdir;
    return base === undefined ? undefined : safePath(join(base, "tmp.XXXXXXXXXX"));
  }
  const pwdTemplate = !changesDirectory && PWD_PREFIX.test(template) ? template.replace(PWD_PREFIX, cwd) : template;
  const resolvedTemplate = resolveTmpdirPrefix(pwdTemplate, tmpdir);
  if (resolvedTemplate === undefined || !resolvedTemplate.endsWith("XXX") || resolvedTemplate.split("/").includes("..")) {
    return undefined;
  }
  if (isAbsolute(resolvedTemplate)) {
    return resolvedDirectory === undefined ? safePath(resolvedTemplate) : undefined;
  }
  if (resolvedDirectory !== undefined) {
    return safePath(join(resolvedDirectory, resolvedTemplate));
  }
  return changesDirectory ? undefined : safePath(join(cwd, resolvedTemplate));
}

function resolveTmpdir(environment: MktempVariableEnvironment): string | undefined {
  const value = environment.TMPDIR;
  if (value === undefined || value === "") {
    return "/tmp";
  }
  return SAFE_PATH_VALUE.test(value) ? value : undefined;
}

function resolveTmpdirPrefix(value: string, tmpdir: string | undefined): string | undefined {
  const match = TMPDIR_PREFIX.exec(value);
  const fallback = match?.[1];
  let prefix: string | undefined = "";
  if (match) {
    prefix = fallback !== undefined && tmpdir === "/tmp" ? fallback : tmpdir;
  }
  const resolved = match ? `${prefix ?? ""}${value.slice(match[0].length)}` : value;
  if ((match && prefix === undefined) || /[$`'"\s]/u.test(resolved)) {
    return undefined;
  }
  return resolved;
}

function safePath(value: string): string | undefined {
  const normalized = normalize(value);
  return SAFE_PATH_VALUE.test(normalized) ? normalized : undefined;
}

function substituteAssignedVariables(command: string, assignments: ReadonlyMap<string, PathAssignment>, bodies: readonly Span[]): string {
  const state: ScanState = { singleQuoted: false, doubleQuoted: false, trapQuoted: false };
  let output = "";
  for (let index = 0; index < command.length; index += 1) {
    const body = bodies.find((span) => span.start === index);
    if (body) {
      output += command.slice(body.start, body.end);
      index += body.end - index - 1;
      continue;
    }
    const character = command[index] ?? "";
    if (character === "\\" && !state.singleQuoted) {
      output += command.slice(index, index + 2);
      index += 1;
      continue;
    }
    updateQuoteState(state, character, output);
    const replacement = character === "$" && (!state.singleQuoted || state.trapQuoted)
      ? variableReplacement(command, index, assignments)
      : undefined;
    if (replacement) {
      output += replacement.value;
      index += replacement.length - 1;
      continue;
    }
    output += character;
  }
  return output;
}

function updateQuoteState(state: ScanState, character: string, output: string): void {
  if (character === "'" && !state.doubleQuoted) {
    state.singleQuoted = !state.singleQuoted;
    state.trapQuoted = state.singleQuoted && TRAP_PREFIX.test(output);
  }
  if (character === '"' && !state.singleQuoted) {
    state.doubleQuoted = !state.doubleQuoted;
  }
}

function variableReplacement(
  command: string,
  offset: number,
  assignments: ReadonlyMap<string, PathAssignment>,
): { readonly value: string; readonly length: number } | undefined {
  const match = /^\$(?:\{(\w+)\}|(\w+))/u.exec(command.slice(offset));
  if (!match) {
    return undefined;
  }
  const assignment = assignments.get(match[1] ?? match[2] ?? "");
  if (!assignment || offset < assignment.position) {
    return undefined;
  }
  return { value: assignment.value, length: match[0].length };
}
