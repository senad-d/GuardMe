import { lstat, readdir } from "node:fs/promises";
import { isAbsolute } from "node:path";

import { buildsBefore } from "./build-commands.ts";
import { type CommandWords, type ExecutableCommandSegment, callWords, extractCommandWords, isCredentialOnlyByKeyword, isNullOutputSink } from "./commands.ts";
import { expandHome } from "./paths.ts";
import { GLOB_START } from "./recursive-search.ts";
import { containsCredentialKeyword, secretNaming } from "./sensitive-paths.ts";
import type { ShellWord } from "./shell-words.ts";

export function braceChoices(text: string, limit: number): readonly string[] | undefined {
  if (text.length > 1024) return undefined;
  const open = new Set([text]);
  const choices = new Set<string>();
  for (const choice of open) {
    if (open.size > limit * 2) return undefined;
    const [group, inner = ""] = /\{([^{}]*)\}/u.exec(choice) ?? [];
    if (group === undefined) {
      choices.add(choice.replaceAll("\0<", "{").replaceAll("\0>", "}"));
      continue;
    }
    const items = inner.includes(",") ? inner.split(",") : braceRange(inner, limit) ?? [isBraceRange(inner) ? "*" : `\0<${inner}\0>`];
    for (const item of items) open.add(choice.replace(group, () => item));
  }
  return [...choices].filter(Boolean);
}

function isBraceRange(text: string): boolean {
  const separator = text.indexOf("..", 1);
  return separator !== -1 && separator + 2 < text.length && !text.includes("/");
}

// bash 3.2, the /bin/bash of macOS, leaves a range with a step as text and drops the leading zeros that later
// versions keep. Only the form that every bash expands the same way is expanded here.
const NUMBER_RANGE = /^(-?(?:0|[1-9]\d{0,14}))\.\.(-?(?:0|[1-9]\d{0,14}))$/u;
const LETTER_RANGE = /^(?:[a-z]\.\.[a-z]|[A-Z]\.\.[A-Z])$/u;

export function braceRange(inner: string, limit: number): readonly string[] | undefined {
  const numbers = NUMBER_RANGE.exec(inner);
  if (!numbers && !LETTER_RANGE.test(inner)) return undefined;
  const [first, last] = numbers ? [Number(numbers[1]), Number(numbers[2])] : [inner.codePointAt(0) ?? 0, inner.codePointAt(3) ?? 0];
  const count = Math.abs(last - first) + 1;
  if (count > limit) return undefined;
  return Array.from({ length: count }, (_unused, index) => {
    const value = first + (last >= first ? index : -index);
    return numbers ? String(value) : String.fromCodePoint(value);
  });
}

interface PatternOptions {
  readonly hidden?: boolean;
  readonly quoted?: boolean;
}

export async function wildcardFiles(pattern: string, directory: string, limit: number, options: PatternOptions = {}): Promise<readonly string[] | undefined> {
  const located = (path: string) => isAbsolute(path) ? path : `${directory}/${path}`;
  let found = [""];
  for (const part of pattern.split(/(?<=\/)/u)) {
    const next: string[] = [];
    for (const start of found) {
      const names = /[*?[]/u.test(part) ? await matchingNames(located(start), part, options) : [part];
      if (!names || next.length + names.length > limit) return undefined;
      next.push(...names.map((name) => start + name));
    }
    found = next;
  }
  const existing = await Promise.all(found.map((path) => lstat(located(path)).then(() => [path], () => [])));
  return existing.flat();
}

const NOTHING_TO_LIST: ReadonlySet<unknown> = new Set(["ENOENT", "ENOTDIR", "EACCES", "EPERM"]);

async function matchingNames(folder: string, part: string, { hidden = false, quoted = false }: PatternOptions): Promise<readonly string[] | undefined> {
  const names = await readdir(folder).catch((error: NodeJS.ErrnoException) => NOTHING_TO_LIST.has(error.code) ? [] : undefined);
  if (!names || names.some((name) => name.includes("\uFFFD"))) return undefined;
  const end = part.endsWith("/") ? "/" : "";
  const dotted = part.startsWith(".");
  const shape = (quoted ? part : maskBracketPattern(part)).toLowerCase();
  const texts = shape.split(/[*?\0]/u);
  const shortest = shape.replaceAll("*", "").length;
  const anyLength = /[*\0]/u.test(shape);
  const fits = (name: string) => /[^ -~]/u.test(name) || ((anyLength ? name.length >= shortest : name.length === shortest) &&
    name.startsWith(texts[0] ?? "") && name.endsWith(texts.at(-1) ?? "") && texts.every((text) => name.includes(text)));
  names.sort(compareNames);
  return [...(dotted && !quoted ? [".", ".."] : []), ...names]
    .filter((name) => (dotted || hidden || !name.startsWith(".")) && fits(name.toLowerCase() + end))
    .map((name) => name + end);
}

function compareNames(left: string, right: string): number {
  if (left === right) return 0;
  return left < right ? -1 : 1;
}

function maskBracketPattern(part: string): string {
  const first = part.indexOf("[");
  const last = part.lastIndexOf("]");
  if (first === -1 || last <= first + 1) return part;
  return `${part.slice(0, first)}\0${part.slice(last + 1)}`;
}

export const ENTERING_COMMANDS: ReadonlySet<string | undefined> = new Set(["cd", "pushd"]);
const FOLDER_OR_PATTERN_COMMANDS: ReadonlySet<string | undefined> = new Set([".", "eval", "popd", "shopt", "source", ...ENTERING_COMMANDS]);

const startsInOrder = ({ sourceKind }: ExecutableCommandSegment) => sourceKind === "top-level" || sourceKind === "pipeline";

export function changesPatterns(command: CommandWords, user?: ExecutableCommandSegment, followsFolders = false): boolean {
  if (callWords(command).some(({ value }) => value.includes("GLOBIGNORE"))) return true;
  const changing = command.segments.filter(({ commandName, argv }) => (FOLDER_OR_PATTERN_COMMANDS.has(commandName) && !(followsFolders && ENTERING_COMMANDS.has(commandName))) ||
    (commandName === "trap" && argv.slice(2).some((signal) => signal !== "EXIT")));
  const at = user?.inOrder && startsInOrder(user) ? user.invocation.words[0]?.start : undefined;
  return at === undefined ? changing.length > 0 : changing.some((segment) => !startsInOrder(segment) || (segment.invocation.words[0]?.start ?? 0) < at);
}

export type SegmentFolder = (command: CommandWords, segment: ExecutableCommandSegment) => string | undefined;

const MAX_FILES = 512;
const TOO_MANY_FILES = `the call reaches more than ${MAX_FILES} files, or a folder that cannot be listed`;

export interface WrittenOutPatterns {
  readonly command: string;
  readonly doubt?: string;
  readonly onlyNamedLikeSecrets?: readonly string[];
}

export function isNamedLikeSecret(file: string): boolean {
  return isCredentialOnlyByKeyword(file) && secretNaming(file, true) !== "secret";
}

export async function writeOutReadPatterns(command: string, directory: string, homeDir: string | undefined, folderOf?: SegmentFolder): Promise<WrittenOutPatterns> {
  if (!GLOB_START.test(command) && !/[+@!]\(/u.test(command)) return { command };
  const words = extractCommandWords(command);
  const patterns = new Map(words.segments.flatMap((segment) =>
    (CHILD_KINDS.has(segment.sourceKind) ? childPatterns(command, segment) : readPatterns(segment)).map((word) => [word.start, { ...word, segment }] as const)));
  let written = command;
  let doubt: string | undefined;
  let limit = MAX_FILES;
  const onlyNamedLikeSecrets: string[] = [];
  for (const { value, start, end, groupPattern, segment } of [...patterns.values()].sort((left, right) => right.start - left.start)) {
    const folder = patternFolder(words, segment, directory, folderOf);
    const files = folder === undefined ? "the call changes the folder or how patterns match" : await filesBehind(value, command.slice(start, end), { directory: folder, homeDir, limit, mayAppear: mayMakeFiles(words, segment) });
    if (typeof files === "string") {
      doubt = `GuardMe cannot check the files behind '${groupPattern ? command.slice(start, end) : value}': ${files}. Name the files, or search a folder: rg -g '*.ts' text src.`;
      continue;
    }
    limit -= files.length;
    const others = withoutCredentialNames(value, files, onlyNamedLikeSecrets);
    written = written.slice(0, start) + others.map(quoted).join(" ") + written.slice(end);
  }
  return { command: written, ...(doubt === undefined ? {} : { doubt }), ...(onlyNamedLikeSecrets.length > 0 ? { onlyNamedLikeSecrets } : {}) };
}

function patternFolder(words: CommandWords, segment: ExecutableCommandSegment, directory: string, folderOf: SegmentFolder | undefined): string | undefined {
  if (!changesPatterns(words, segment)) return directory;
  return changesPatterns(words, segment, true) ? undefined : folderOf?.(words, segment);
}

function withoutCredentialNames(pattern: string, files: readonly string[], namedFiles: string[]): readonly string[] {
  if (containsCredentialKeyword(pattern)) return files;
  const named = files.filter(isNamedLikeSecret);
  if (named.length === files.length) return files;
  namedFiles.push(...named);
  return files.filter((file) => !named.includes(file));
}

const MAKES_NO_FILE: ReadonlySet<string> = new Set([".", ":", "[", "[[", "cd", "date", "echo", "exit", "export", "false", "printf", "pwd", "set", "sleep", "test", "true", "wait"]);

export function mayMakeFiles(command: CommandWords, user?: ExecutableCommandSegment): boolean {
  if (user && buildsBefore(command, user.segmentId)) return false;
  const at = user?.inOrder && startsInOrder(user) ? user.invocation.words[0]?.start : undefined;
  return command.segments.some((segment) => segment.segmentId !== user?.segmentId && (at === undefined || (segment.invocation.words[0]?.start ?? 0) < at) &&
    (segment.classification.pathAccesses.some(({ action, rawPath }) => action !== "read" && action !== "list" && !isNullOutputSink(rawPath)) ||
      (segment.action !== "read" && segment.action !== "list" && !MAKES_NO_FILE.has(segment.commandName ?? ""))));
}

const isPattern = ({ dynamic, value }: ShellWord) => dynamic && GLOB_START.test(value.replace(/\$\{\w+\}/gu, ""));

function readPatterns({ invocation, classification, matchedPatterns }: ExecutableCommandSegment): readonly ShellWord[] {
  return invocation.words.filter((word) => {
    const accesses = isPattern(word) ? classification.pathAccesses.filter(({ rawPath }) => rawPath === word.value) : [];
    return accesses.length > 0 && accesses.every(({ action }) => action === "read" || (action === "edit" && matchedPatterns.includes("sed -i")));
  });
}

const CHILD_KINDS: ReadonlySet<string> = new Set(["wrapper", "package-runner"]);

function childPatterns(command: string, { invocation: { words } }: ExecutableCommandSegment): readonly ShellWord[] {
  const [first] = words;
  const last = words.at(-1);
  if (!first || !last || !words.some(isPattern)) return [];
  const [alone, ...children] = extractCommandWords(command.slice(first.start, last.end)).segments;
  if (!alone || children.length > 0 || alone.invocation.words.length !== words.length) return [];
  return words.filter((word, index) => {
    const twin = alone.invocation.words[index];
    if (twin?.value !== word.value || !isPattern(twin) || word.value.includes("{}")) return false;
    return alone.classification.pathAccesses.every(({ rawPath, action }) => rawPath !== twin.value || action === "read");
  });
}

const PLAIN_QUOTES = /(["'])([^"'*?[\]{},\\$`~]*)\1/gu;

async function filesBehind(
  pattern: string,
  typed: string,
  { directory, homeDir, limit, mayAppear }: { readonly directory: string; readonly homeDir: string | undefined; readonly limit: number; readonly mayAppear: boolean },
): Promise<readonly string[] | string> {
  const unsupported = unsupportedReadPattern(pattern, typed);
  if (unsupported) return unsupported;
  const files = new Set<string>();
  const choices = braceChoices(pattern, limit) ?? [];
  for (const choice of new Set([...choices, pattern])) {
    const names = await filesForChoice(choice, choices.includes(choice) ? mayAppear : undefined, pattern, directory, homeDir, limit);
    if (typeof names === "string") return names;
    for (const name of names) files.add(name);
    if (files.size > limit) return TOO_MANY_FILES;
  }
  if (files.size === 0) return TOO_MANY_FILES;
  return [...files].some((file) => file.startsWith("-")) ? "a file name starts with a dash, so the command takes it as an option" : [...files];
}

async function filesForChoice(choice: string, mayAppear: boolean | undefined, pattern: string, directory: string, homeDir: string | undefined, limit: number): Promise<readonly string[] | string> {
  const path = expandHome(choice, homeDir);
  if (path.startsWith("~")) return "it names the home folder of another user";
  const names = GLOB_START.test(path) ? await wildcardFiles(path, directory, limit) : [path];
  if (!names) return TOO_MANY_FILES;
  if (names.length > 0 || mayAppear === undefined) return names;
  if (!mayAppear) return [path];
  const subject = choice === pattern ? "it" : `'${choice}'`;
  return `${subject} matches no file, and the call can make one`;
}

function unsupportedReadPattern(pattern: string, typed: string): string | undefined {
  if (/[$`()<>]/u.test(typed.replace(PLAIN_QUOTES, "")) || typed.replace(PLAIN_QUOTES, "$2") !== pattern) {
    return "it holds a variable, a command, a group such as @(a|b), an escape or quoted pattern characters";
  }
  return undefined;
}

export function quoted(name: string): string {
  if (/^[\w@%+=:,./-]+$/u.test(name)) return name;
  const escaped = name.replaceAll("'", String.raw`'\''`);
  return `'${escaped}'`;
}
