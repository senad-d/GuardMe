import { readFile, stat } from "node:fs/promises";
import { basename, resolve } from "node:path";

import { type CommandWords, type ExecutableCommandSegment, extractCommandWords, shellLoopLists } from "./commands.ts";
import { type NormalizePolicyPathOptions, expandHome } from "./paths.ts";
import { output, systemProgram } from "./process-table.ts";
import { containsCredentialKeyword, isProtectedEnvFileSegment } from "./sensitive-paths.ts";
import { segmentFolders } from "./shell-target-facts.ts";
import type { ShellWord } from "./shell-words.ts";

const MAX_ID_FILE_BYTES = 4096;
const MAX_NESTING = 4;
const MAX_PROBES = 16;
const MAX_WORDS = 2000;
const PARENT = /^\$(?:PPID|\{PPID\})$/u;
const VARIABLE = /^\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\})$/u;
const SUBSTITUTION = /^(?:\$\((.*)\)|`(.*)`)$/su;
const FILE_SUBSTITUTION = /^\s*<\s*([^\s<>()&|;$`'"]+)\s*$/u;

type Segment = ExecutableCommandSegment;
type Binding = { readonly words: readonly ShellWord[] } | { readonly fedTo: Segment } | "unknown";

export interface IdScope {
  readonly words: CommandWords;
  readonly bindings: ReadonlyMap<string, Binding>;
  readonly place: NormalizePolicyPathOptions;
  readonly parent?: string;
  readonly nesting: number;
  readonly probes: Map<string, Promise<string>>;
  readonly read: { words: number };
}

export function idScope(command: string, words: CommandWords, place: NormalizePolicyPathOptions, parent?: string): IdScope {
  return { words, bindings: nameBindings(command, words), place, ...(parent === undefined ? {} : { parent }), nesting: 0, probes: new Map(), read: { words: 0 } };
}

const SETTERS: ReadonlySet<string> = new Set(["export", "local", "declare", "typeset", "readonly"]);
const ASSIGNED = /^([A-Za-z_]\w*)(\+?)=(.*)$/su;

export function nameBindings(command: string, { segments, idleWords }: CommandWords): ReadonlyMap<string, Binding> {
  const bindings = new Map<string, Binding>();
  const bind = (name: string, binding: Binding) => {
    bindings.set(name, bindings.has(name) ? "unknown" : binding);
  };
  const setters = segments.filter(({ commandName = "" }) => SETTERS.has(commandName)).flatMap(({ effectiveWords }) => effectiveWords.slice(1));
  for (const word of [...idleWords, ...setters]) {
    const [, name, adds, value] = ASSIGNED.exec(word.value) ?? [];
    if (name && (value || adds)) bind(name, adds ? "unknown" : { words: [{ ...word, value: value ?? "" }] });
  }
  for (const { name, values } of shellLoopLists(command)) bind(name, { words: values });
  for (const segment of segments) {
    if (segment.commandName !== "read") continue;
    const names = segment.effectiveWords.slice(1).filter(({ value }) => value !== "-r");
    const binding: Binding = names.length === 1 ? { fedTo: segment } : "unknown";
    for (const { value } of names) bind(value, binding);
  }
  return bindings;
}

export function assignedWord(word: ShellWord, bindings: ReadonlyMap<string, Binding>): ShellWord {
  const [, plain, braced] = word.dynamic ? VARIABLE.exec(word.value) ?? [] : [];
  const binding = bindings.get(plain ?? braced ?? "");
  const [only, ...more] = typeof binding === "object" && "words" in binding ? binding.words : [];
  return only && !only.dynamic && more.length === 0 ? only : word;
}

export async function wordIds(word: ShellWord, segment: Segment, scope: IdScope): Promise<readonly string[]> {
  const group = word.value.startsWith("-");
  const text = await wordText(group ? { ...word, value: word.value.slice(1) } : word, segment, scope);
  const ids = idsIn(text);
  return group ? ids.slice(0, 1).map((id) => `-${id}`) : ids;
}

const idsIn = (text = ""): readonly string[] => text.split(/\s+/u).filter((part) => /^-?\d+$/u.test(part));

async function wordText(word: ShellWord, segment: Segment, scope: IdScope): Promise<string | undefined> {
  const { value, dynamic } = word;
  if (!dynamic) return value;
  if (scope.nesting >= MAX_NESTING) return undefined;
  if ((scope.read.words += 1) > MAX_WORDS) throw new Error("too many words");
  const deeper = { ...scope, nesting: scope.nesting + 1 };
  if (PARENT.test(value)) return scope.parent;
  const [, plain, braced] = VARIABLE.exec(value) ?? [];
  const name = plain ?? braced;
  if (name) return boundText(scope.bindings.get(name), segment, deeper);
  const [, dollar, backtick] = SUBSTITUTION.exec(value) ?? [];
  const inner = dollar ?? backtick;
  if (inner === undefined) return undefined;
  const folders = segmentFolders(scope.words, segment.segmentId, scope.place);
  const [, file] = FILE_SUBSTITUTION.exec(inner) ?? [];
  if (file) return fileText([file], folders, scope);
  const words = extractCommandWords(inner);
  const texts = await Promise.all(folders.map((folder) => writtenText({ ...deeper, words, place: { ...scope.place, baseDirectory: folder } })));
  return joined(texts);
}

function boundText(binding: Binding | undefined, segment: Segment, scope: IdScope): Promise<string | undefined> {
  if (binding === undefined || binding === "unknown") return Promise.resolve(undefined);
  if ("fedTo" in binding) return inputText(binding.fedTo, scope);
  return wordsText(binding.words, segment, scope);
}

const joined = (texts: readonly (string | undefined)[], separator = "\n"): string => texts.filter((text) => text !== undefined).join(separator);

async function wordsText(words: readonly ShellWord[], segment: Segment, scope: IdScope): Promise<string> {
  return joined(await Promise.all(words.map((word) => wordText(word, segment, scope))), " ");
}

const levelOf = ({ sourceKind }: Segment): string => sourceKind === "pipeline" ? "top-level" : sourceKind;

async function writtenText(scope: IdScope): Promise<string> {
  const level = scope.words.segments.filter((segment) => levelOf(segment) === "top-level");
  const last = level.filter((_segment, index) => !level[index + 1]?.piped);
  return joined(await Promise.all(last.map((segment) => stageText(segment, scope))));
}

function stageBefore(segment: Segment, { words: { segments } }: IdScope): Segment | undefined {
  const level = segments.filter((other) => levelOf(other) === levelOf(segment));
  return segment.piped ? level[level.indexOf(segment) - 1] : undefined;
}

export async function inputText(segment: Segment, scope: IdScope): Promise<string | undefined> {
  const input = segment.invocation.redirects.find(({ operator }) => operator === "<");
  if (input) return input.target.dynamic ? undefined : fileText([input.target.value], segmentFolders(scope.words, segment.segmentId, scope.place), scope);
  const before = stageBefore(segment, scope);
  return before && stageText(before, scope);
}

const KEEPS_OUTPUT = /^(?:<|2>|2>>|2>&)$/u;

async function stageText(segment: Segment, scope: IdScope): Promise<string | undefined> {
  const { commandName = "", effectiveWords, invocation: { redirects } } = segment;
  const words = effectiveWords.slice(1);
  if (redirects.some(({ operator }) => !KEEPS_OUTPUT.test(operator))) return undefined;
  const name = basename(commandName);
  if (name === "echo") return wordsText(words, segment, scope);
  if (name === "printf") return /^(?:%[ds](?:\\n| )?)+$/u.test(words[0]?.value ?? "") ? wordsText(words.slice(1), segment, scope) : undefined;
  if (name === "cat") return filesOrInput(await Promise.all(words.map((word) => wordText(word, segment, scope))), segment, scope);
  if (words.some(({ dynamic }) => dynamic)) return undefined;
  const args = words.map(({ value }) => value);
  if (name === "head" || name === "tail") return lineCountText(name, args, segment, scope);
  if (SOURCES.has(name)) return SOURCES.get(name)?.(args) ? probe(name, args, scope) : undefined;
  const filter = FILTERS.get(name)?.(args);
  const input = filter && await inputText(segment, scope);
  return input === undefined ? undefined : filter?.(input);
}

function filesOrInput(names: readonly (string | undefined)[], segment: Segment, scope: IdScope): Promise<string | undefined> {
  if (names.length === 0) return inputText(segment, scope);
  return fileText(names.filter((name) => name !== undefined), segmentFolders(scope.words, segment.segmentId, scope.place), scope);
}

async function fileText(names: readonly string[], folders: readonly string[], { place }: IdScope): Promise<string> {
  const paths = new Set(folders.flatMap((folder) => names.map((name) => resolve(folder, expandHome(name, place.homeDir)))));
  return joined(await Promise.all([...paths].map(idFileText)));
}

async function idFileText(path: string): Promise<string | undefined> {
  if (path.split("/").some(isProtectedEnvFileSegment) || containsCredentialKeyword(path)) return undefined;
  const found = await stat(path).catch(() => undefined);
  if (!found?.isFile() || found.size > MAX_ID_FILE_BYTES) return undefined;
  const text = await readFile(path, "utf8").catch(() => "");
  return /^[\d\s-]*$/u.test(text) ? text : undefined;
}

type Accepts = (args: readonly string[]) => boolean;
type Filter = (input: string) => string | Promise<string>;

const SOURCES: ReadonlyMap<string, Accepts> = new Map([
  ["pgrep", () => true],
  ["pidof", () => true],
  ["ps", () => true],
  ["lsof", asksForPorts],
]);

const LSOF_FLAGS = /^-[tnPaw]+$/u;
const LSOF_PORT = /^(?:[46])?(?:tcp|udp)?(?:@(?:localhost|[\d.]+))?:[\w,-]+$/iu;
const LSOF_STATE = /^(?:tcp|udp):\^?[\w,^]+$/iu;

// `lsof -i` and `lsof -s` take their value from the same word or from the next one.
function asksForPorts(args: readonly string[]): boolean {
  const spelled = args.join(" ").replace(/(^| )-([tnPaw]*)([is]) ?(?=[^- ])/gu, "$1-$2$3=").split(" ").filter(Boolean);
  const names = spelled.every((arg) => {
    const [, state, value = ""] = /^-[tnPaw]*(?:i|(s))=(.*)$/u.exec(arg) ?? [];
    return LSOF_FLAGS.test(arg) || (state ? LSOF_STATE : LSOF_PORT).test(value);
  });
  return names && spelled.some((arg) => /^-[nPaw]*t/u.test(arg)) && spelled.some((arg) => /^-[tnPaw]*i=/u.test(arg));
}

function probe(name: string, args: readonly string[], { probes }: IdScope): Promise<string> | undefined {
  const program = systemProgram(name);
  if (!program) return undefined;
  const key = [name, ...args].join("\0");
  const cached = probes.get(key);
  if (cached !== undefined) return cached;
  if (probes.size >= MAX_PROBES) return undefined;
  const running = output(program, name === "lsof" ? ["-nP", ...args] : args);
  probes.set(key, running);
  return running;
}

const FILTERS: ReadonlyMap<string, (args: readonly string[]) => Filter | undefined> = new Map([
  ["grep", (args) => lineSelection(args)],
  ["egrep", (args) => lineSelection(["-E", ...args])],
  ["fgrep", (args) => lineSelection(["-F", ...args])],
  ["awk", ([program = "", ...rest]) => rest.length === 0 ? columnFilter(program) : undefined],
  ["sort", (args) => args.every((arg) => /^-[nru]+$/u.test(arg)) ? (input) => filtered("sort", args, input) : undefined],
  ["uniq", (args) => args.length === 0 ? (input) => filtered("uniq", args, input) : undefined],
]);

function lineSelection(args: readonly string[]): Filter | undefined {
  const options = args.slice(0, -1);
  const pattern = args.at(-1);
  if (pattern === undefined || pattern.startsWith("-") || !options.every((arg) => /^-[EFGivwx]+$/u.test(arg))) return undefined;
  return (input) => filtered("grep", [...options, "-e", pattern], input);
}

function filtered(name: string, args: readonly string[], input: string): Promise<string> {
  const program = systemProgram(name);
  return program ? output(program, args, { input }) : Promise.resolve("");
}

function awkFilterParts(program: string): { selections: readonly (Filter | undefined)[]; column: number } | undefined {
  const predicate = /\s*(!?)\/((?:[^/\\]|\\.)+)\//uy;
  const conjunction = /\s*&&/uy;
  const selections: (Filter | undefined)[] = [];
  let start = 0;
  let hasConjunction = false;
  for (;;) {
    predicate.lastIndex = start;
    const condition = predicate.exec(program);
    if (!condition) {
      if (hasConjunction) return undefined;
      break;
    }
    const [, not, pattern = ""] = condition;
    selections.push(lineSelection([...(not ? ["-v"] : []), "-E", pattern.replaceAll(String.raw`\/`, "/")]));
    start = predicate.lastIndex;
    conjunction.lastIndex = start;
    if (!conjunction.test(program)) break;
    start = conjunction.lastIndex;
    hasConjunction = true;
  }
  const print = /^\{\s*print\s+\$(\d+)\s*(?:;\s*)?\}$/u.exec(program.slice(start).trim());
  return print ? { selections, column: Number(print[1]) } : undefined;
}

function columnFilter(program: string): Filter | undefined {
  const parts = awkFilterParts(program);
  if (!parts) return undefined;
  const { column, selections } = parts;
  return async (input) => {
    let text = input;
    for (const selection of selections) text = await selection?.(text) ?? "";
    return text.split("\n").map((line) => column === 0 ? line : line.trim().split(/\s+/u)[column - 1] ?? "").join("\n");
  };
}

function lineCountParts(text: string): { count: number; file: string } | undefined {
  const [prefix = "", digits] = /^(?:-n ?|-)(\d+)/u.exec(text) ?? [];
  const suffix = prefix === "" ? text : text.slice(prefix.length).replace(/^ /u, "");
  if (suffix === "" || /^[^\s-]\S*$/u.test(suffix)) return { count: Number(digits ?? "10"), file: suffix };
  // Without a separator, a final digit may also start the operand.
  const file = text.slice(prefix.length - 1);
  if (digits && digits.length > 1 && /^\d\S*$/u.test(file)) return { count: Number(digits.slice(0, -1)), file };
  return undefined;
}

async function lineCountText(name: string, args: readonly string[], segment: Segment, scope: IdScope): Promise<string | undefined> {
  const parts = lineCountParts(args.join(" "));
  if (!parts) return undefined;
  const { count, file } = parts;
  const text = await filesOrInput(file ? [file] : [], segment, scope);
  const lines = text?.replace(/\n$/u, "").split("\n");
  return (name === "head" ? lines?.slice(0, count) : lines?.slice(-count))?.join("\n");
}
