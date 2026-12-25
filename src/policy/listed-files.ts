import { execFile } from "node:child_process";
import { access, constants, realpath } from "node:fs/promises";
import { delimiter, isAbsolute, join, resolve } from "node:path";

import type { PolicyAction } from "./action.ts";
import { type ExecutableCommandSegment, classifyShellCommand, extractCommandWords } from "./commands.ts";
import { isPathInside } from "./paths.ts";
import { quoted } from "./shell-patterns.ts";
import type { ShellWord } from "./shell-words.ts";

const SYSTEM_FIND = "/usr/bin/find";
const LISTING_TIMEOUT_MS = 3000;
const MAX_LISTING_BYTES = 64 * 1024;
const MAX_LISTED_FILES = 512;

const PLAIN_NAME = /^(?!-)[\w@%+,./-]+$/u;
const EXACT_NAME = /^(?!-)[^\0-\u001f\u007f]+$/u;

const FIND_FLAGS: ReadonlySet<string> = new Set(["(", ")", "!", "-not", "-a", "-and", "-o", "-or", "-prune", "-empty", "-print", "-print0"]);
const ANY_TEXT = /^[^\0]*$/u;
const FIND_TESTS: ReadonlyMap<string, RegExp> = new Map([
  ["-name", ANY_TEXT],
  ["-iname", ANY_TEXT],
  ["-path", ANY_TEXT],
  ["-ipath", ANY_TEXT],
  ["-type", /^[bcdflps](?:,[bcdflps])*$/u],
  ["-maxdepth", /^\d+$/u],
  ["-mindepth", /^\d+$/u],
  ["-size", /^[+-]?\d+[ckMG]?$/u],
  ["-newer", PLAIN_NAME],
  // A file that only grows older enters `-mmin +N` between the check and the run. It cannot enter `-mmin -N`.
  ["-mmin", /^-\d+$/u],
  ["-mtime", /^-\d+$/u],
]);

const SORT_FLAGS = /^-[bdfhinrRuVz]+$/u;
const LINE_FILTERS: ReadonlyMap<string, (args: readonly string[], nul: boolean) => boolean> = new Map([
  ["sort", (args, nul) => args.every((arg) => SORT_FLAGS.test(arg)) && args.some((arg) => arg.includes("z")) === nul],
  ["uniq", (args, nul) => args.length === 0 && !nul],
  ["head", (args, nul) => !nul && isLineCount(args)],
  ["tail", (args, nul) => !nul && isLineCount(args)],
  ["grep", isLineSelection],
  ["egrep", isLineSelection],
  ["fgrep", isLineSelection],
]);

function isLineCount(args: readonly string[]): boolean {
  return /^(?:-n [+-]?\d+|-n[+-]?\d+|-\d+|)$/u.test(args.join(" "));
}

// `grep -o` and `grep -n` change the text of a line, so the name that reaches `xargs` is no longer a name that `find` printed.
function isLineSelection(args: readonly string[], nul: boolean): boolean {
  const pattern = args.findIndex((arg) => !/^-[EFivwx]+$/u.test(arg));
  return !nul && pattern === args.length - 1 && !args[pattern]?.startsWith("-");
}

const READERS: ReadonlySet<string> = new Set(["cat", "head", "tail", "wc", "grep", "egrep", "fgrep", "rg", "ls", "sed"]);
const NAME_READERS: ReadonlySet<string> = new Set(["stat", "file", "basename", "dirname", "du", "nl", "md5", "md5sum", "sha1sum", "sha256sum", "shasum"]);
const NAME_READER_ARG = /^(?:-[A-Za-z0-9]+|[\w%:.,/ -]*)$/u;
const UNSAFE_NAME_READER_ARGS: ReadonlyMap<string, RegExp> = new Map([["file", /^-[a-zA-Z]*[Cfm]/u], ["md5sum", /c/u], ["sha1sum", /c/u], ["sha256sum", /c/u], ["shasum", /c/u]]);

const COMPANIONS: ReadonlySet<string> = new Set([
  ...READERS, ...NAME_READERS, ...LINE_FILTERS.keys(), "find", "xargs", "printf", "echo", "test", "[", "[[", "true", "false", ":", "cut", "tr", "date", "pwd", "command", "which", "type",
  "jq", "diff", "comm", "column", "paste", "rev", "tac", "seq", "git", "tee",
]);
const TOP_LEVEL_KINDS: ReadonlySet<string> = new Set(["top-level", "pipeline", "find-exec", "wrapper"]);
const GIT_READ_COMMANDS: ReadonlySet<string> = new Set([
  "status", "diff", "log", "show", "ls-files", "ls-tree", "rev-parse", "rev-list", "describe", "blame", "shortlog", "merge-base", "cat-file", "diff-tree", "name-rev", "for-each-ref",
]);
// `rg --pre`, `sort --compress-program` and `git diff --ext-diff` start another program, which could make a file while `find` runs.
const STARTS_A_PROGRAM = /^--(?:pre|compress-program|ext-diff|textconv)/u;
const READ_ACTIONS: ReadonlySet<PolicyAction> = new Set(["read", "list"]);

interface ListedCall {
  readonly roots: readonly string[];
  readonly listing: readonly string[];
  readonly nul: boolean;
  readonly exact: boolean;
  readonly remove: readonly [number, number];
  readonly childText: string;
  readonly insertAt: number;
  readonly separate: boolean;
}

type Segment = ExecutableCommandSegment;

export async function writeOutListedFiles(command: string, cwd: string): Promise<string | undefined> {
  if (process.platform === "win32" || !/\bfind\b/u.test(command) || !/^[\t\n -~]+$/u.test(command) || /\(\)|\bfunction\b|\balias\b/u.test(command)) return undefined;
  const { segments } = extractCommandWords(command);
  const consumers = segments.filter(({ classification }) => classification.uncheckedRuntimeOperands);
  if (consumers.length === 0 || !segments.every(onlyReads) || !(await runsSystemFind())) return undefined;
  const calls: ListedCall[] = [];
  for (const child of consumers) {
    const carrier = carrierOf(segments, child);
    if (!carrier) return undefined;
    const call = carrier.argv[0] === "find" ? execCall(command, carrier, child) : xargsCall(command, segments, carrier, child);
    if (!call) return undefined;
    calls.push(call);
  }
  let written = command;
  let left = MAX_LISTED_FILES;
  for (const call of calls.sort((a, b) => b.insertAt - a.insertAt)) {
    const files = await listedFiles(call, cwd, left);
    if (!files) return undefined;
    left -= files.length;
    written = writeOut(written, call, files);
  }
  return classifyShellCommand(written).uncheckedRuntimeOperands ? undefined : written;
}

function writeOut(command: string, { remove: [from, to], childText, insertAt, separate }: ListedCall, files: readonly string[]): string {
  const names = files.map(quoted).join(" ");
  if (separate) {
    const call = files.length > 0 ? `${childText} ${names} ; ` : "";
    return command.slice(0, insertAt) + call + command.slice(insertAt, from) + command.slice(to);
  }
  return command.slice(0, from) + command.slice(to, insertAt) + (files.length > 0 ? ` ${names}` : "") + command.slice(insertAt);
}

function onlyReads({ commandName = "", argv, classification, hardDenied, dangerous, requiresUserDecision, sourceKind, invocation: { words } }: Segment): boolean {
  if (hardDenied || dangerous || requiresUserDecision || !COMPANIONS.has(commandName) || argv[0] !== commandName || words[0]?.value !== commandName || !TOP_LEVEL_KINDS.has(sourceKind)) return false;
  if ((classification.review && !classification.uncheckedRuntimeOperands) || argv.some((arg) => STARTS_A_PROGRAM.test(arg))) return false;
  if (commandName === "git" && !GIT_READ_COMMANDS.has(argv[1] ?? "")) return false;
  return classification.pathAccesses.every(({ action, fileRedirect }) => READ_ACTIONS.has(action) || (action === "write" && (fileRedirect === true || commandName === "tee")));
}

function carrierOf(segments: readonly Segment[], child: Segment): Segment | undefined {
  const [first] = child.invocation.words;
  const last = child.invocation.words.at(-1);
  if (!first || !last || (child.sourceKind !== "find-exec" && child.sourceKind !== "wrapper")) return undefined;
  const name = child.sourceKind === "find-exec" ? "find" : "xargs";
  return segments.find(({ argv, invocation: { words }, sourceKind }) => argv[0] === name && words[0]?.value === name && (sourceKind === "top-level" || sourceKind === "pipeline") &&
    words[0].start < first.start && last.end <= (words.at(-1)?.end ?? 0));
}

function findArguments(words: readonly ShellWord[]): { readonly roots: readonly string[]; readonly expression: readonly ShellWord[] } | undefined {
  const start = words.findIndex(({ value }, index) => index > 0 && /^[-(!]/u.test(value));
  const roots = words.slice(1, start === -1 ? words.length : start);
  if (roots.length === 0 || roots.some(({ value, dynamic }) => dynamic || !EXACT_NAME.test(value) || value.split("/").includes(".."))) return undefined;
  return { roots: roots.map(({ value }) => value), expression: start === -1 ? [] : words.slice(start) };
}

function findTests(expression: readonly ShellWord[]): readonly (readonly string[])[] | undefined {
  const parts: (readonly string[])[] = [];
  for (let index = 0; index < expression.length; index += 1) {
    const { value, dynamic } = expression[index]!;
    if (dynamic) return undefined;
    if (FIND_FLAGS.has(value)) {
      parts.push([value]);
      continue;
    }
    const operand = expression[index + 1];
    if (!operand || operand.dynamic || !FIND_TESTS.get(value)?.test(operand.value)) return undefined;
    parts.push([value, operand.value]);
    index += 1;
  }
  return parts;
}

const isPrint = ([name]: readonly string[]) => name === "-print" || name === "-print0";

function readerText(command: string, words: readonly ShellWord[]): string | undefined {
  const [name, ...args] = words.map(({ value }) => value);
  if (!name || words.some(({ dynamic }) => dynamic)) return undefined;
  const unsafe = UNSAFE_NAME_READER_ARGS.get(name);
  const isNameReader = NAME_READERS.has(name) && args.every((arg) => NAME_READER_ARG.test(arg) && !(arg.startsWith("-") && unsafe?.test(arg)));
  return READERS.has(name) || isNameReader ? command.slice(words[0]!.start, words.at(-1)!.end) : undefined;
}

function execCall(command: string, find: Segment, child: Segment): ListedCall | undefined {
  const { words } = find.invocation;
  const found = findArguments(words);
  const exec = found?.expression.findIndex(({ value }) => value === "-exec") ?? -1;
  if (!found || exec === -1) return undefined;
  const { expression } = found;
  const end = expression.findIndex(({ value }, index) => index > exec + 1 && (value === ";" || value === "+") && expression[index - 1]?.value === "{}");
  const group = expression.slice(exec, end + 1);
  const childWords = group.slice(1, -2);
  const placeholder = group.at(-2);
  const typedPlaceholder = placeholder ? command.slice(placeholder.start, placeholder.end) : "";
  if (end === -1 || childWords.length === 0 || childWords[0]?.start !== child.invocation.words[0]?.start || !/^(?:\{\}|'\{\}'|"\{\}")$/u.test(typedPlaceholder) ||
    childWords.some(({ value }) => value.includes("{}"))) return undefined;
  const [before, after] = [findTests(expression.slice(0, exec)), findTests(expression.slice(end + 1))];
  const childText = readerText(command, childWords);
  if (!childText || !before || !after) return undefined;
  const listing = [...found.roots, ...before.filter((part) => !isPrint(part)).flat(), "-print0", ...after.filter((part) => !isPrint(part)).flat()];
  return { roots: found.roots, listing, nul: true, exact: true, remove: [group[0]!.start, group.at(-1)!.end], childText, insertAt: words[0]!.start, separate: true };
}

function xargsCall(command: string, segments: readonly Segment[], xargs: Segment, child: Segment): ListedCall | undefined {
  const { words } = xargs.invocation;
  const at = words.findIndex(({ start }) => start === child.invocation.words[0]?.start);
  const options = xargsOptions(words.slice(1, at).map(({ value }) => value));
  const childText = at > 0 ? readerText(command, words.slice(at)) : undefined;
  if (!options || !childText || words.slice(0, at).some(({ dynamic }) => dynamic) || !xargs.piped) return undefined;
  const stage = listingStage(command, segments, xargs, options.nul);
  if (stage?.argv[0] !== "find" || stage.invocation.words[0]?.value !== "find" || stage.piped) return undefined;
  const found = findArguments(stage.invocation.words);
  if (!found) return undefined;
  const tests = findTests(found.expression);
  if (!tests) return undefined;
  const prints = tests.filter(isPrint);
  if (prints.some(([print]) => (print === "-print0") !== options.nul) || (options.nul && prints.length === 0)) return undefined;
  const listing = [...found.roots, ...tests.flat()];
  return { roots: found.roots, listing, nul: options.nul, exact: options.nul, remove: [words[0]!.start, words[at]!.start], childText, insertAt: words.at(-1)!.end, separate: false };
}

function listingStage(command: string, segments: readonly Segment[], xargs: Segment, nul: boolean): Segment | undefined {
  let stage = xargs;
  for (let index = segments.indexOf(xargs) - 1; index >= 0; index -= 1) {
    const before = segments[index]!;
    if (before.sourceKind !== "top-level" && before.sourceKind !== "pipeline") return undefined;
    if (!/^\s*\|\s*$/u.test(command.slice(endOf(before), stage.invocation.words[0]!.start))) return undefined;
    stage = before;
    if (!before.piped) break;
    const [name = "", ...args] = before.argv;
    if (before.invocation.words.some(({ dynamic }) => dynamic) || before.invocation.redirects.length > 0 || !LINE_FILTERS.get(name)?.(args, nul)) return undefined;
  }
  return stage;
}

function endOf({ invocation: { words, redirects } }: Segment): number {
  return Math.max(...words.map(({ end }) => end), ...redirects.map(({ target }) => target.end));
}

function xargsOptions(options: readonly string[]): { readonly nul: boolean } | undefined {
  let nul = false;
  for (let index = 0; index < options.length; index += 1) {
    const option = options[index]!;
    if (option === "--null") nul = true;
    else if (option === "--no-run-if-empty") continue;
    else if (/^-[0r]+$/u.test(option)) nul ||= option.includes("0");
    else if (/^-[0r]*[nP]\d+$/u.test(option)) nul ||= option.includes("0");
    else if (/^-[0r]*[nP]$/u.test(option) && /^\d+$/u.test(options[index + 1] ?? "")) {
      nul ||= option.includes("0");
      index += 1;
    } else return undefined;
  }
  return { nul };
}

async function listedFiles({ roots, listing, nul, exact }: ListedCall, cwd: string, limit: number): Promise<readonly string[] | undefined> {
  const project = await realpath(cwd).catch(() => undefined);
  const folders = await Promise.all(roots.map((root) => realpath(resolve(cwd, root)).catch(() => undefined)));
  if (project === undefined || folders.some((folder) => folder === undefined || !isPathInside(project, folder))) return undefined;
  const output = await new Promise<string | undefined>((resolveOutput) => {
    execFile(SYSTEM_FIND, listing, { cwd, timeout: LISTING_TIMEOUT_MS, maxBuffer: MAX_LISTING_BYTES }, (error, stdout) => resolveOutput(error ? undefined : stdout));
  });
  if (output === undefined) return undefined;
  if (output === "") return [];
  const separator = nul ? "\0" : "\n";
  if (!output.endsWith(separator)) return undefined;
  // Keep the inspection projection in code-unit order, independent of the user's locale.
  const names = output.slice(0, -1).split(separator).sort((a, b) => a < b ? -1 : Number(a > b));
  const allowed = exact ? EXACT_NAME : PLAIN_NAME;
  return names.length <= limit && names.every((name) => allowed.test(name) && !name.split("/").includes("..")) ? names : undefined;
}

// bash looks a command up in each folder of PATH in order, and reads a leading `~/` there as the home folder.
async function runsSystemFind(): Promise<boolean> {
  const home = process.env.HOME ?? "";
  for (const entry of (process.env.PATH ?? "").split(delimiter)) {
    const folder = entry.startsWith("~/") && isAbsolute(home) ? join(home, entry.slice(2)) : entry;
    if (!isAbsolute(folder)) return false;
    const candidate = join(folder, "find");
    if (await access(candidate, constants.X_OK).then(() => true, () => false)) {
      return Promise.all([realpath(candidate), realpath(SYSTEM_FIND)]).then(([found, system]) => found === system, () => false);
    }
  }
  return false;
}
