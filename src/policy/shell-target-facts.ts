import { execFile } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { glob, open, realpath, stat } from "node:fs/promises";
import { basename, isAbsolute, relative, resolve } from "node:path";

import type { PathTarget, PolicyAction, PolicyTarget, ShellArgument, TrackedPath } from "./action.ts";
import { type CommandClassification, type CommandPathAccess, type CommandWords, type ExecutableCommandSegment, type RuntimeFileInvocation, callWords, extractExecutableCommandSegments, nativeExecutableCandidate } from "./commands.ts";
import { credentialScanArgs } from "./grep-args.ts";
import { findNames, findOnlyLists, namesOnly } from "./name-words.ts";
import { type NormalizePolicyPathOptions, type PathLookups, expandHome, isPathInside, isPathPermissionError, normalizePolicyPath, pathTargetFromNormalizedPath, toPosixPath } from "./paths.ts";
import { GLOB_START, type RecursiveSearchRoot, type SearchedNames, recursiveSearchRoots, searchedNames } from "./recursive-search.ts";
import { searchTexts } from "./search-texts.ts";
import { braceChoices, changesPatterns, ENTERING_COMMANDS, wildcardFiles } from "./shell-patterns.ts";
import type { Redirect, ShellWord } from "./shell-words.ts";

const REMOVAL_ACTIONS: ReadonlySet<PolicyAction> = new Set(["delete", "move", "rename"]);
const UNRESOLVED_PATH = /[$`*?[\]{}]/u;
const CLIMBS = /^\.\.(?:\/|$)/u;
const GIT_EXECUTABLE = process.platform === "win32" ? String.raw`C:\Program Files\Git\cmd\git.exe` : "/usr/bin/git";
const FILE_PROBE_TIMEOUT_MS = 3000;
const MAX_RUNTIME_FILE_OUTPUT = 32 * 1024;
const MAX_RUNTIME_FILES = 512;
const MAX_TRACKED_LOOKUPS = 16;
const NATIVE_MAGIC: ReadonlySet<string> = new Set(["7f454c46", "feedface", "feedfacf", "cefaedfe", "cffaedfe", "cafebabe"]);

export async function trackedRemovalTargets(classification: CommandClassification, cwd: string, targets: readonly PolicyTarget[] = []): Promise<readonly TrackedPath[]> {
  const raws = [...new Set(classification.pathAccesses.filter((access) => REMOVAL_ACTIONS.has(access.action)).map((access) => access.rawPath))];
  const climbed = (raw: string) => CLIMBS.test(raw) ? targets.flatMap((target) => target.kind === "path" && target.raw === raw && target.startFolder !== undefined && target.absolutePath !== undefined ? [target.absolutePath] : []) : [];
  const facts = await Promise.all(raws.slice(0, MAX_TRACKED_LOOKUPS).flatMap((raw) => [raw, ...new Set(climbed(raw))].map((path) => trackedPathFact(raw, path, cwd))));
  return facts.filter((fact): fact is TrackedPath => fact !== undefined);
}

// `env HOME="$HOME"` hands a variable on with the value it has.
const KEEPS_VALUE = /^(\w+)=\$(?:\1|\{\1\})$/u;

function foundNames(args: readonly string[]): SearchedNames | undefined {
  const branches = args.join("\0").split(/\0(?:-o|-or|,)\0/u).map((branch) => branch.split("\0"));
  const names = branches.map((branch) => findNames(branch).wanted.filter((index) => /^-i?name$/u.test(branch[index - 1] ?? "")).map((index) => branch[index] ?? ""));
  return names.every((branch) => branch.length > 0) ? searchedNames({ wanted: names.flat(), skipped: [] }) : undefined;
}

async function trackedPathFact(raw: string, path: string, cwd: string): Promise<TrackedPath | undefined> {
  if (raw === "" || raw.startsWith("~") || UNRESOLVED_PATH.test(raw)) {
    return undefined;
  }
  const absolute = resolve(cwd, path);
  if (!isPathInside(cwd, absolute) || absolute === resolve(cwd)) {
    return undefined;
  }
  const relativePath = toPosixPath(relative(cwd, absolute));
  const entries = await gitLsFiles(cwd, relativePath);
  if (entries.length === 0) {
    return undefined;
  }
  return { raw, tree: entries.some((entry) => entry !== relativePath) };
}

export async function gitLsFiles(cwd: string, relativePath: string): Promise<readonly string[]> {
  const output = await new Promise<string>((resolveOutput) => {
    execFile(GIT_EXECUTABLE, ["ls-files", "-z", "--", `:(literal)${relativePath}`], { cwd, timeout: FILE_PROBE_TIMEOUT_MS, maxBuffer: 1024 * 1024 }, (error, stdout) => {
      resolveOutput(error && !stdout ? "" : String(stdout));
    });
  });
  return output.split("\0").filter(Boolean);
}

const MAX_IGNORE_CHECKS = 200;

export async function gitIgnoredPaths(folder: string, paths: readonly string[]): Promise<ReadonlySet<string>> {
  if (paths.length > MAX_IGNORE_CHECKS) return new Set();
  const output = await new Promise<string>((resolveOutput) => {
    execFile(GIT_EXECUTABLE, ["-c", "core.fsmonitor=false", "-c", "core.quotePath=false", "check-ignore", "--", folder, ...paths], { cwd: folder, timeout: FILE_PROBE_TIMEOUT_MS, maxBuffer: 1024 * 1024 }, (error, stdout) => {
      resolveOutput(error ? "" : String(stdout));
    });
  });
  const ignored = new Set(output.split("\n").filter(Boolean));
  // rg also reads an ignored folder when the command names that folder itself.
  return ignored.has(folder) ? new Set() : ignored;
}

export async function runtimeFileOperands(source: RuntimeFileInvocation["source"], cwd: string): Promise<readonly string[] | undefined> {
  if (process.platform === "win32") return undefined;
  const executable = source.kind === "find" ? "/usr/bin/find" : GIT_EXECUTABLE;
  const args = source.kind === "find"
    ? [source.root, ...source.tests, "-print0"]
    : ["-c", "core.fsmonitor=false", "ls-files", "-z"];
  const output = await new Promise<string | undefined>((resolveOutput) => {
    execFile(executable, args, { cwd, timeout: FILE_PROBE_TIMEOUT_MS, maxBuffer: MAX_RUNTIME_FILE_OUTPUT }, (error, stdout) => {
      resolveOutput(error ? undefined : stdout);
    });
  });
  if (output === "") return [];
  if (!output?.endsWith("\0")) return undefined;
  const paths = output.slice(0, -1).split("\0");
  if (paths.length > MAX_RUNTIME_FILES || paths.some((path) => !/^(?!-)[\w./-]+$/u.test(path) || path.split("/").includes(".."))) {
    return undefined;
  }
  return paths;
}

export async function expandGlob(pattern: string, cwd: string, limit: number): Promise<readonly string[]> {
  const matches: string[] = [];
  try {
    for await (const match of glob(pattern, { cwd })) {
      matches.push(match);
      if (matches.length > limit) {
        break;
      }
    }
  } catch {
    return [];
  }
  return matches;
}

const MAX_FOLDER_CHECKS = 20_000;

const TEXT_COMMANDS: ReadonlySet<string> = new Set(["basename", "dirname", "echo", "printf"]);
const LISTING_COMMANDS: ReadonlySet<string> = new Set(["[", "[[", "awk", "df", "du", "fd", "file", "find", "ggrep", "grep", "ls", "readlink", "realpath", "rg", "stat", "test", "tree"]);

const DECLARING_COMMANDS: ReadonlySet<string> = new Set(["declare", "export", "local", "readonly", "typeset"]);

const COMPARISONS: ReadonlySet<string> = new Set(["=", "==", "!=", "=~", "<", ">"]);

function isCompared(words: readonly ShellWord[], index: number): boolean {
  return /^(?:\[\[?|test)$/u.test(words[0]?.value ?? "") && [index - 1, index + 1].some((at) => COMPARISONS.has(words[at]?.value ?? ""));
}

const FOLDER_VARIABLES: ReadonlySet<string> = new Set(["CDPATH", "HOME", "OLDPWD", "PWD"]);

function isHereString(redirects: readonly Redirect[], word: ShellWord): boolean {
  return redirects.some(({ operator, target }) => target === word && /^\d*<<<$/u.test(operator));
}

const FOLDER_READERS: ReadonlySet<string> = new Set([
  "7z", "7za", "7zz", "bsdtar", "code2prompt", "cp", "cpio", "diff", "ditto", "files-to-prompt", "gcp", "gln", "gtar", "jar", "ln", "pax", "repomix", "rsync", "scp", "tar", "zip",
]);

function readsFolders({ commandName = "", argv }: ExecutableCommandSegment): boolean {
  return FOLDER_READERS.has(commandName) || (commandName === "git" && argv.includes("--no-index")) || (commandName === "docker" && argv.includes("cp")) ||
    (commandName === "find" && argv.some((arg) => EXECDIR.test(arg))) || (commandName === "fd" && argv.some((arg) => /^(?:-[A-Za-z]*[xX]|--exec)/u.test(arg)));
}

interface WordUse {
  readonly folderAllowed: boolean;
  readonly folderNamed?: boolean;
  readonly starts: readonly string[];
  readonly search?: RecursiveSearchRoot;
  readonly reads?: SearchedNames;
}

export async function shellArguments(command: CommandWords, options: NormalizePolicyPathOptions): Promise<readonly ShellArgument[] | undefined> {
  const { segments, idleWords } = command;
  const takesNames = segments.some(takesRuntimeNames);
  const piped = segments.some((segment) => segment.piped);
  const reread = callWords(command).some(({ value }) => /\$\{?(?:_|BASH_REMATCH)\b/u.test(value));
  const substituted = segments.some(({ sourceKind }) => sourceKind.endsWith("substitution"));
  const { all, known, linked } = startFolders(command, options);
  const words = new Map<ShellWord, WordUse>();
  for (const word of takesNames ? idleWords.filter(({ value }) => value !== "/") : []) {
    words.set(word, { folderAllowed: false, starts: all });
    addParts(words, word, all);
  }
  const isNamedElsewhere = (name: string, word?: ShellWord) => {
    const reference = new RegExp(String.raw`\b${name}\b`, "u");
    return callWords(command).some((other) => other !== word && reference.test(other.value));
  };
  const isHandedOn = (word: ShellWord) => {
    const name = ASSIGNMENT.exec(word.value)?.[1];
    return name !== undefined && !isNamedElsewhere(name, word);
  };
  const isKeptFor = ({ commandName = "", effectiveWords }: ExecutableCommandSegment) => /^(?:read|mapfile|readarray)$/u.test(commandName) &&
    effectiveWords.slice(1).some((word) => /^[A-Za-z_]\w*$/u.test(word.value) && (FOLDER_VARIABLES.has(word.value) || isNamedElsewhere(word.value, word)));
  const context = { all, known, takesNames, piped, reread, substituted, isHandedOn, isKeptFor };
  for (const segment of segments) addSegmentWords(words, segment, context);
  if ([...words.values()].reduce((count, { starts }) => count + starts.length, 0) > MAX_FOLDER_CHECKS) return undefined;
  return placeShellWords(words, linked, changesPatterns(command, undefined, true), options);
}

interface SegmentWordContext {
  readonly all: readonly string[];
  readonly known: ReadonlyMap<ShellWord, readonly string[]>;
  readonly takesNames: boolean;
  readonly piped: boolean;
  readonly reread: boolean;
  readonly substituted: boolean;
  readonly isHandedOn: (word: ShellWord) => boolean;
  readonly isKeptFor: (segment: ExecutableCommandSegment) => boolean;
}

function addSegmentWords(words: Map<ShellWord, WordUse>, segment: ExecutableCommandSegment, context: SegmentWordContext): void {
  const { all, known, takesNames, piped, reread, substituted, isHandedOn, isKeptFor } = context;
  const { argv, effectiveWords, invocation, sourceKind } = segment;
  const commandName = basename(argv[0] ?? "").toLowerCase();
  const written = invocation.redirects.some(({ operator, target }) => /^(?:1?>[>|]?|&>>?)$/u.test(operator) && target.value !== "/dev/null");
  const isPrinted = !/^(?:\[\[?|test)$/u.test(commandName) && (piped || written || (substituted && sourceKind !== "top-level"));
  const passedOn = takesNames && (reread || isPrinted);
  const printsWords = TEXT_COMMANDS.has(commandName) && !passedOn && !argv[1]?.startsWith("-v");
  const operands = new Set(credentialScanArgs(commandName, argv.slice(1), /^(?:g?grep|rg)$/u.test(commandName)));
  const searches = recursiveSearchRoots([segment]);
  const texts = searchTexts(commandName, effectiveWords);
  const printsMatches = argv.some((arg) => /^(?:-[a-zA-Z]*o|--only-matching)/u.test(arg));
  const onlyNames = namesOnly(commandName, argv.slice(1), segment.namesStay === true);
  const reads = commandName === "find" ? foundNames(argv.slice(1)) : undefined;
  const handsFilesOn = commandName === "find" && !findOnlyLists(argv.slice(1)) && !onlyShowsNames(segment);
  const isPlainText = (word: ShellWord) => {
    if (onlyNames.has(word.value) || KEEPS_VALUE.test(word.value)) return true;
    if (texts.has(word)) return !(takesNames && printsMatches);
    if (takesNames) return false;
    const isBeforeProgram = effectiveWords.length > 0 && !effectiveWords.includes(word);
    return (isBeforeProgram && isHandedOn(word)) || (isHereString(invocation.redirects, word) && !isKeptFor(segment)) || isCompared(effectiveWords, effectiveWords.indexOf(word));
  };
  for (const word of [...invocation.words, ...invocation.redirects.map(({ target }) => target)]) {
    const search = searches.find(({ raw }) => raw === word.value);
    classifySegmentWord(words, word, segment, context, { commandName, printsWords, isPlainText, operands, passedOn, handsFilesOn, search, reads });
  }
  const here = searches.find(({ raw }) => !invocation.words.some(({ value }) => value === raw));
  const last = invocation.words.at(-1);
  if (here && last) words.set({ ...last, value: here.raw, dynamic: false }, { folderAllowed: false, starts: known.get(last) ?? all, search: here, reads: here.reads });
}

interface SegmentWordUse {
  readonly commandName: string;
  readonly printsWords: boolean;
  readonly isPlainText: (word: ShellWord) => boolean;
  readonly operands: ReadonlySet<string>;
  readonly passedOn: boolean;
  readonly handsFilesOn: boolean;
  readonly search: RecursiveSearchRoot | undefined;
  readonly reads: SearchedNames | undefined;
}

function classifySegmentWord(words: Map<ShellWord, WordUse>, word: ShellWord, segment: ExecutableCommandSegment, context: SegmentWordContext, use: SegmentWordUse): void {
  const { effectiveWords, invocation, targetPaths } = segment;
  const { all, known, takesNames } = context;
  const { commandName, printsWords, isPlainText, operands, search, reads } = use;
  const isKept = !invocation.words.includes(word) || ASSIGNMENT.test(word.value);
  const partsUseful = TEXT_COMMANDS.has(commandName) ? !printsWords : isKept;
  if (takesNames && partsUseful) addParts(words, word, all);
  const starts = known.get(word) ?? all;
  if (word === effectiveWords[0]) {
    words.set(word, { folderAllowed: isBareName(word.value), starts });
    return;
  }
  const isPattern = word.dynamic && GLOB_START.test(word.value);
  const isOperand = effectiveWords.includes(word);
  const isText = printsWords || (isOperand && !operands.has(word.value)) || (word.value === "/" && !targetPaths.includes("/"));
  if (ignoreArgument(word, isPattern, printsWords, isText, isPlainText)) {
    words.delete(word);
    return;
  }
  const isAssigned = ASSIGNMENT.test(word.value) && (DECLARING_COMMANDS.has(commandName) || !isOperand);
  const folderUse = argumentFolderUse(segment, { isAssigned, isOperand, isText, isPattern }, context, use);
  words.set(word, { ...folderUse, folderNamed: folderUse.folderNamed && !/[$`]/u.test(withEnvironment(word)), starts, search, reads: search?.reads ?? reads });
}

function ignoreArgument(word: ShellWord, isPattern: boolean, printsWords: boolean, isText: boolean, isPlainText: SegmentWordUse["isPlainText"]): boolean {
  return (isPlainText(word) && !isPattern) || (isText && !(isPattern && !printsWords));
}

function argumentFolderUse(segment: ExecutableCommandSegment, { isAssigned, isOperand, isText, isPattern }: { isAssigned: boolean; isOperand: boolean; isText: boolean; isPattern: boolean }, context: SegmentWordContext, use: SegmentWordUse) {
  const listing = isListing(segment);
  const allowed = isAssigned ? !context.takesNames : listing && !use.passedOn && !use.handsFilesOn;
  const named = !isAssigned && isOperand && !listing && !TEXT_COMMANDS.has(use.commandName) && !readsFolders(segment);
  return { folderAllowed: allowed && !isText && !use.search && !(isPattern && readsNames(segment)), folderNamed: named && !isPattern };
}

async function placeShellWords(words: ReadonlyMap<ShellWord, WordUse>, linked: ReadonlySet<string>, hidden: boolean, options: NormalizePolicyPathOptions): Promise<readonly ShellArgument[]> {
  const lookups: PathLookups = { roots: new Map(), entries: new Map() };
  const placed = new Map<string, Promise<PathTarget>>();
  const placeOf = (path: string) => {
    const known = placed.get(path);
    if (known) return known;
    const place = normalizePolicyPath(path, { ...options, lookups }).then(pathTargetFromNormalizedPath);
    placed.set(path, place);
    return place;
  };
  const named = await Promise.all([...words].map(async ([word, { folderAllowed, folderNamed, starts, search, reads }]) => {
    const names = wordNames(word, options.homeDir).flatMap((name) => [
      ...starts.flatMap((folder) => namesFrom(folder, name, linked).map((part) => ({ folder, name: part }))),
      ...climbingNames(name, starts, options.homeDir),
    ]);
    const paths = await Promise.all(names.map(async ({ folder, name }) => {
      const files = folderAllowed ? [] : await expandedNames(name, folder, word.dynamic, hidden || word.groupPattern === true);
      return [name, ...files].flatMap((file) => isAbsolute(file) ? [file] : [`${folder}/${file}`, resolve(folder, file)]);
    }));
    const literal = expandHome(word.value, options.homeDir);
    const direct = new Set(isAbsolute(literal) ? [literal] : starts.map((folder) => `${folder}/${literal}`));
    const targets = await Promise.all([...new Set(paths.flat())].map((path) => placeOf(path).catch((error: unknown) => {
      if (direct.has(path) && isPathPermissionError(error)) throw error;
      return undefined;
    })));
    const use = { raw: word.value, ...(folderAllowed ? { folderAllowed: true as const } : {}), ...(folderNamed ? { folderNamed: true as const } : {}), ...(search ? { recursiveSearch: true, searchIncludesHidden: search.includesHidden } : {}), ...(reads ? { reads } : {}) };
    return targets.flatMap((target) => target ? [{ ...target, ...use }] : []);
  }));
  return named.flat();
}

export async function namesInEnteredFolders(command: CommandWords, accesses: readonly CommandPathAccess[], options: NormalizePolicyPathOptions): Promise<readonly PathTarget[]> {
  const named = accesses.filter(({ rawPath }) => !isAbsolute(rawPath) && !/(?:^~)|[$`]/u.test(rawPath));
  if (named.length === 0) return [];
  const { all, known, before } = startFolders(command, options, false);
  const base = resolve(options.baseDirectory ?? options.cwd);
  const isEntered = (folder: string) => resolve(folder) !== base && !/[$`]/u.test(folder) && (isPathInside(options.cwd, folder) || existsSync(folder));
  const paths = new Map(named.flatMap(({ rawPath, segmentId, byVariable }) => {
    const { words = [], redirects = [] } = command.segments.find((segment) => segment.segmentId === segmentId)?.invocation ?? {};
    const own = [...words, ...redirects.map(({ target }) => target)];
    const typed = own.filter(({ value }) => value === rawPath);
    const anchors = typed.length > 0 ? typed : own;
    const anywhere = byVariable ? [] : all;
    const starts = anchors.length > 0 ? anchors.flatMap((word) => known.get(word) ?? before.get(word) ?? anywhere) : anywhere;
    return starts.filter(isEntered).flatMap((folder) => [`${folder}/${rawPath}`, resolve(folder, rawPath)].map((path) => [`${rawPath}\0${path}`, { raw: rawPath, path, startFolder: resolve(folder) }] as const));
  }));
  const targets = await Promise.all([...paths.values()].map(({ raw, path, startFolder }) =>
    normalizePolicyPath(path, options).then((found) => ({ ...pathTargetFromNormalizedPath(found), raw, fromEnteredFolder: true as const, startFolder }), () => undefined)));
  return targets.filter((target) => target !== undefined);
}

export function namesOnlyInEnteredFolders(command: CommandWords, accesses: readonly CommandPathAccess[], options: NormalizePolicyPathOptions): ReadonlySet<string> {
  const climbs = ({ rawPath, tree }: CommandPathAccess): boolean => [rawPath, tree?.kind === "copy" ? tree.destination : ""].some((path) => CLIMBS.test(path));
  if (!accesses.some((access) => access.directoryChange || climbs(access))) return new Set();
  const { known, returns } = startFolders(command, options, false);
  const base = resolve(options.baseDirectory ?? options.cwd);
  const isElsewhere = (access: CommandPathAccess): boolean => {
    const { rawPath, segmentId, directoryChange } = access;
    if (!directoryChange && !climbs(access)) return false;
    if (directoryChange && returns.has(segmentId)) return true;
    const { words = [], redirects = [] } = command.segments.find((segment) => segment.segmentId === segmentId)?.invocation ?? {};
    const typed = [...words, ...redirects.map(({ target }) => target)].filter(({ value }) => value === rawPath);
    if (isAbsolute(rawPath) || rawPath.startsWith("~") || typed.length === 0) return false;
    return typed.every((word) => {
      const starts = word.dynamic ? [] : known.get(word) ?? [];
      return starts.length > 0 && starts.every((folder) => resolve(folder) !== base && isPathInside(options.cwd, folder));
    });
  };
  const fromHere = new Set(accesses.filter((access) => !isElsewhere(access)).map(({ rawPath }) => rawPath));
  return new Set(accesses.map(({ rawPath }) => rawPath).filter((rawPath) => !fromHere.has(rawPath)));
}

export function scriptStartFolders(command: CommandWords, segmentId: number, rawPath: string, options: NormalizePolicyPathOptions, upward = false): readonly (string | undefined)[] {
  const { words = [] } = command.segments.find((segment) => segment.segmentId === segmentId)?.invocation ?? {};
  const { all, known, before } = startFolders(command, options, false);
  const base = options.baseDirectory ?? options.cwd;
  const name = expandHome(rawPath, options.homeDir);
  const holders = new Map<string, string | undefined>();
  const starts = [...new Set(words.flatMap((word) => known.get(word) ?? before.get(word) ?? all))];
  for (const folder of starts) {
    const holder = holderOf(folder, name, upward ? options.cwd : folder);
    if (holder !== undefined) holders.set(realFolder(holder), realFolder(holder) === realFolder(base) ? undefined : holder);
  }
  if (holders.size > 0) return [...holders.values()];
  const [only = base, ...others] = starts;
  return [upward || others.length > 0 || realFolder(only) === realFolder(base) ? undefined : only];
}

export function segmentFolders(command: CommandWords, segmentId: number, options: NormalizePolicyPathOptions, tracksPastLinks = false): readonly string[] {
  const { segments } = command;
  for (let index = segments.findIndex((segment) => segment.segmentId === segmentId); index > 0 && segments[index]?.afterAnd; index -= 1) {
    const { commandName, invocation: { words } } = segments[index - 1] ?? segments[0]!;
    if (commandName !== "cd") continue;
    const folder = words.length === 2 && !words[1]?.dynamic ? expandHome(words[1]?.value ?? "", options.homeDir) : "";
    if (isAbsolute(folder)) return [resolve(folder)];
    break;
  }
  const [first] = segments.find((segment) => segment.segmentId === segmentId)?.invocation.words ?? [];
  const { all, known, before } = startFolders(command, options, false, tracksPastLinks);
  const folders = first ? known.get(first) ?? before.get(first) ?? all : all;
  return [...new Set((folders.length > 0 ? folders : all).map((folder) => resolve(folder)))];
}

function holderOf(folder: string, name: string, top: string): string | undefined {
  for (let current = resolve(folder); ; current = resolve(current, "..")) {
    if (existsSync(resolve(current, name))) return current;
    if (current === resolve(top) || !isPathInside(top, current) || current === resolve(current, "..")) return undefined;
  }
}

function realFolder(folder: string): string {
  try {
    return realpathSync.native(folder);
  } catch {
    return resolve(folder);
  }
}

const ASSIGNMENT = /^(\w+)(?:\[[^\]]*\])?\+?=/u;

function addParts(words: Map<ShellWord, WordUse>, text: ShellWord, starts: readonly string[]): void {
  const values = defaultValues(text.value).split(/[\0\s,;:|=]+/u);
  for (const value of values.length > 1 ? new Set(values) : []) {
    const isBare = isBareName(value) && !/[*?[]/u.test(value);
    const isNoFile = isBare && !/[$`]/u.test(value) && !starts.some((folder) => existsSync(resolve(folder, value)));
    if (isNoFile || value.startsWith("~") || !/[^/.*]/u.test(value)) continue;
    words.set({ ...text, value }, { folderAllowed: isBare, starts });
  }
}

function isBareName(value: string): boolean {
  return !value.slice(1).includes("/");
}

function readsNames({ commandName = "", argv }: ExecutableCommandSegment): boolean {
  return argv.some((arg) => {
    const call = `${commandName} ${arg}`;
    return /^(?:(?:awk|g?grep|rg) |file -\w*[fm])/u.test(call) || /^\w+ --?[\w-]*(?:files?|from)(?:=|$)/u.test(call);
  });
}

function isListing({ commandName = "", argv }: ExecutableCommandSegment): boolean {
  const runsCommand = argv.some((arg) => /^(?:fd (?:-[A-Za-z]*[xX]|--exec)|find -(?:exec|ok)dir$)/u.test(`${commandName} ${arg}`));
  return LISTING_COMMANDS.has(commandName) && !runsCommand;
}

const SHOWS_NO_CONTENT: ReadonlySet<string> = new Set(["basename", "dirname", "du", "echo", "ls", "printf", "readlink", "realpath", "stat", "test"]);

function onlyShowsNames({ commandName = "", argv }: ExecutableCommandSegment): boolean {
  if (commandName !== "find") return false;
  const started = argv.flatMap((arg, index) => /^-(?:exec|ok)$/u.test(arg) ? [basename(argv[index + 1] ?? "")] : []);
  return started.length > 0 && started.every((name) => SHOWS_NO_CONTENT.has(name)) && !argv.some((arg) => EXECDIR.test(arg));
}

function takesRuntimeNames(segment: ExecutableCommandSegment): boolean {
  if (onlyShowsNames(segment)) return false;
  if (segment.classification.uncheckedRuntimeOperands) return true;
  if (ENTERING_COMMANDS.has(segment.commandName) && segment.effectiveWords.slice(1).some(usesRuntimeOperand)) return true;
  if (/^(?:\[\[?|test)$/u.test(segment.commandName ?? "") || TEXT_COMMANDS.has(segment.commandName ?? "") || DECLARING_COMMANDS.has(segment.commandName ?? "") || isListing(segment)) return false;
  if (/ (?:-T|--files0?-from)[ =]?<\(/u.test(segment.effectiveWords.map(({ value }) => value).join(" "))) return true;
  return segment.effectiveWords.slice(1).some(usesRuntimeOperand) ||
    segment.invocation.words.some((_word, index, words) => /[$`]/u.test(optionFolder(words, index) ?? ""));
}

function usesRuntimeOperand({ value, dynamic }: ShellWord): boolean {
  const name = value.slice(value.lastIndexOf("=") + 1);
  return name === "-" || name === "-@" || (dynamic && !/^https?:\/\//u.test(value) && /\$[\w{(@*]|`/u.test(value));
}

function folderOptionValue(word = ""): string | undefined {
  const shortFlags = /^-\w*/u.exec(word)?.[0] ?? "";
  const lastChangeFlag = shortFlags.lastIndexOf("C");
  if (lastChangeFlag !== -1) return word.slice(lastChangeFlag + 1);

  const delimiter = word.indexOf("=");
  const option = delimiter < 0 ? word : word.slice(0, delimiter);
  if (!/^-[\w-]+$/u.test(option) || /^--(?:ex|in)clude/u.test(option) || !/(?:cd|cwd|dir|directory|prefix)$/u.test(option)) return undefined;
  return delimiter < 0 ? "" : word.slice(delimiter + 1);
}

function optionFolder(words: readonly ShellWord[], index: number): string | undefined {
  const own = folderOptionValue(words[index]?.value);
  if (own !== undefined) return own || undefined;
  return folderOptionValue(words[index - 1]?.value) !== undefined ? words[index]?.value : undefined;
}

const EXECDIR = /^-(?:exec|ok)dir$/u;

function execdirFolders({ commandName, argv }: ExecutableCommandSegment): readonly string[] {
  const end = argv.findIndex((arg) => EXECDIR.test(arg));
  return commandName === "find" && end > 0 ? argv.slice(1, end).filter((arg) => !arg.startsWith("-")) : [];
}

interface StartFolders {
  readonly all: readonly string[];
  readonly linked: ReadonlySet<string>;
  readonly known: ReadonlyMap<ShellWord, readonly string[]>;
  readonly before: ReadonlyMap<ShellWord, readonly string[]>;
  readonly returns: ReadonlySet<number>;
}

function startFolders(command: CommandWords, { cwd, baseDirectory = cwd, homeDir }: NormalizePolicyPathOptions, wide = true, tracksPastLinks = false): StartFolders {
  const { segments } = command;
  const values = callWords(command).map(({ value }) => value);
  const valuesOf = (name: string) => values.some((value) => value.includes(name)) ? values.map((value) => value.replace(/^\w+\+?=/u, "")) : [];
  const cdpath = [process.env.CDPATH ?? "", ...valuesOf("CDPATH")].flatMap((value) => value.split(":"));
  const entered = new Set([baseDirectory, ...cdpath.map((name) => resolve(baseDirectory, expandHome(name, homeDir)))]);
  const all = new Set(wide ? entered : [baseDirectory]);
  const outer = new Set(all);
  const linked = new Set<string>();
  const known = new Map<ShellWord, readonly string[]>();
  const before = new Map<ShellWord, readonly string[]>();
  const repeated: (readonly [readonly ShellWord[], ReadonlySet<string>])[] = [];
  const returns = new Set<number>();
  let current = initialKnownFolder(baseDirectory, entered.size, segments, tracksPastLinks);
  let previous: string | undefined;
  const tracking = { all, entered, outer, linked, known, before, returns, repeated };
  for (const [at, segment] of segments.entries()) {
    const input = segmentFolderInput(segment, wide, homeDir, valuesOf);
    const ownShell = visitSegmentFolders(segment, input, tracking);
    if (ownShell && !segment.chained) current = undefined;
    rememberFolderIfKnown(segment, current, ownShell, input, homeDir, tracking);
    ({ current, previous } = nextSegmentFolder(segment, { current, previous, ownShell }, { cwd, homeDir, oldPwdSet: valuesOf("OLDPWD").length > 0 }, tracking));
    // Each part of a pipe runs in its own shell. zsh runs the last one in the shell itself.
    if (foldersForPipeline(input.enters, segment, segments[at + 1])) current = undefined;
  }
  for (const [words, own] of repeated) {
    const folders = [...all].filter((folder) => !own.has(folder));
    words.forEach((word) => before.set(word, folders));
  }
  return { all: [...all], linked, known, before, returns };
}

function initialKnownFolder(base: string, alternatives: number, segments: readonly ExecutableCommandSegment[], tracksPastLinks: boolean): string | undefined {
  const uncertainLinks = !tracksPastLinks && segments.some(({ commandName }) => commandName === "ln");
  return alternatives > 1 || uncertainLinks ? undefined : base;
}

function segmentFolderInput(segment: ExecutableCommandSegment, wide: boolean, homeDir: string | undefined, valuesOf: (name: string) => readonly string[]) {
  const { commandName = "", argv, invocation: { words } } = segment;
  const enters = commandName === "cd" || commandName === "pushd";
  const links = wide && commandName === "ln";
  const targets = enters || links ? argv.slice(1).filter((arg) => !arg.startsWith("-")) : words.flatMap((_word, index) => optionFolder(words, index) ?? []);
  const goesHome = commandName === "cd" && targets.length === 0 && !argv.includes("-");
  const names = (goesHome ? ["~", ...valuesOf("HOME")] : targets).map((name) => expandHome(name, homeDir));
  const roots = execdirFolders(segment);
  return { enters, links, names, roots, searchedNames: roots.map((name) => expandHome(name, homeDir)) };
}

function rememberFolderIfKnown(segment: ExecutableCommandSegment, current: string | undefined, ownShell: boolean, input: ReturnType<typeof segmentFolderInput>, homeDir: string | undefined, tracking: FolderTracking): void {
  if (ownShell && current !== undefined) trackKnownFolders(segment.invocation, current, input.searchedNames.length === 0, homeDir, tracking);
}

function foldersForPipeline(enters: boolean, segment: ExecutableCommandSegment, next: ExecutableCommandSegment | undefined): boolean {
  return enters && (segment.piped === true || next?.piped === true);
}

interface FolderTracking {
  readonly all: Set<string>;
  readonly entered: Set<string>;
  readonly outer: Set<string>;
  readonly linked: Set<string>;
  readonly known: Map<ShellWord, readonly string[]>;
  readonly before: Map<ShellWord, readonly string[]>;
  readonly returns: Set<number>;
  readonly repeated: (readonly [readonly ShellWord[], ReadonlySet<string>])[];
}

function visitSegmentFolders(
  segment: ExecutableCommandSegment,
  input: ReturnType<typeof segmentFolderInput>,
  tracking: FolderTracking,
): boolean {
  const { enters, links, names, searchedNames } = input;
  const { sourceKind, inOrder, invocation: { words, redirects } } = segment;
  const { outer, entered, linked } = tracking;
  const earlier = [...outer];
  const own = new Set<string>();
  const outsideSubstitution = !sourceKind.endsWith("substitution");
  // New folders are recorded for later segments, not revisited within this segment.
  const snapshot = [...entered];
  for (const start of snapshot) {
    const found = links ? linkTargets(start, names) : foldersBehind(start, names, linked);
    const searched = searchedNames.flatMap((name) => [start, ...found].flatMap((from) => foldersFrom(from, name, linked)));
    for (const folder of [...found, ...searched]) {
      if (noteSegmentFolder(folder, { enters: enters || searched.includes(folder), links, outsideSubstitution }, tracking)) own.add(folder);
    }
  }
  const ownShell = sourceKind === "top-level" || sourceKind === "pipeline";
  const named = [...words, ...redirects.map(({ target }) => target)];
  rememberSegmentFolders(words, named, input, { ordered: ownShell && inOrder === true, own, earlier }, tracking);
  return ownShell;
}

function rememberSegmentFolders(
  words: readonly ShellWord[], named: readonly ShellWord[], { enters, links, roots }: ReturnType<typeof segmentFolderInput>,
  { ordered, own, earlier }: { ordered: boolean; own: ReadonlySet<string>; earlier: readonly string[] }, { outer, before, repeated }: FolderTracking,
): void {
  const moved = enters || links ? named : words.slice(0, Math.max(0, words.findIndex(({ value }) => EXECDIR.test(value)))).filter(({ value }) => roots.includes(value));
  if (ordered) {
    const reached = [...outer];
    for (const word of named) before.set(word, moved.includes(word) ? earlier : reached);
  } else if (moved.length > 0) repeated.push([moved, own]);
}

function noteSegmentFolder(folder: string, place: { enters: boolean; links: boolean; outsideSubstitution: boolean }, { all, outer, entered, linked }: FolderTracking): boolean {
  if (all.size >= 64 && !existsSync(folder)) return false;
  all.add(folder);
  if (place.outsideSubstitution) outer.add(folder);
  if (place.enters || place.links) entered.add(folder);
  if (place.links) linked.add(folder);
  return true;
}

function trackKnownFolders({ words, redirects }: ExecutableCommandSegment["invocation"], current: string, tracksWords: boolean, homeDir: string | undefined, { known, linked }: FolderTracking): void {
  const starts = [current];
  for (const [index, word] of tracksWords ? words.entries() : []) {
    const folder = optionFolder(words, index);
    known.set(word, folder ? [...starts] : starts);
    if (folder) starts.push(...foldersFrom(starts.at(-1) ?? "", expandHome(folder, homeDir), linked));
  }
  for (const { target } of redirects) known.set(target, [current]);
}

function nextSegmentFolder(
  segment: ExecutableCommandSegment, { current, previous, ownShell }: { current: string | undefined; previous: string | undefined; ownShell: boolean },
  { cwd, homeDir, oldPwdSet }: { cwd: string; homeDir: string | undefined; oldPwdSet: boolean }, { linked, returns }: FolderTracking,
) {
  const { invocation: { words }, segmentId } = segment;
  const target = words[0]?.value === "cd" && !words[1]?.dynamic ? words[1]?.value : undefined;
  if (ownShell && current !== undefined && target !== undefined) {
    if (target === "-" && words.length === 2 && previous !== undefined && isPathInside(cwd, previous) && !oldPwdSet) {
      returns.add(segmentId);
      return { current: previous, previous: current };
    }
    if (!target.startsWith("-")) {
      const [typed, real = typed] = foldersFrom(current, expandHome(target, homeDir), linked);
      return { current: real === typed ? typed : undefined, previous: current };
    }
  }
  return { current: changesPatterns({ segments: [segment], idleWords: [] }) ? undefined : current, previous };
}

function foldersBehind(start: string, names: readonly string[], linked: ReadonlySet<string>): readonly string[] {
  const found = new Set<string>();
  let folders: readonly string[] = [start];
  for (const name of names) {
    folders = [...new Set(folders.flatMap((folder) => foldersFrom(folder, name, linked)))];
    for (const folder of folders) found.add(folder);
  }
  return [...found];
}

function foldersFrom(start: string, name: string, linked: ReadonlySet<string>): readonly string[] {
  return namesFrom(start, name, linked).flatMap((part) => {
    const path = isAbsolute(part) ? part : `${start}/${part}`;
    try {
      return [resolve(path), realpathSync.native(path)];
    } catch {
      return [resolve(path)];
    }
  });
}

function namesFrom(folder: string, name: string, linked: ReadonlySet<string>): readonly string[] {
  return linked.has(folder) ? name.split("/").map((_part, index, parts) => parts.slice(index).join("/")) : [name];
}

function linkTargets(start: string, names: readonly string[]): readonly string[] {
  const link = resolve(start, names.at(-1) ?? "");
  const places = [link, resolve(link, "..")];
  return names.flatMap((target) => [resolve(start, target), ...places.map((place) => resolve(place, target)).filter((path) => existsSync(path))]);
}

function withEnvironment({ value, dynamic }: ShellWord): string {
  if (!dynamic) return value;
  return value.replace(/\$(?:\{(\w+)\}|(\w+))/gu, (reference, braced: string | undefined, plain: string | undefined) => process.env[braced ?? plain ?? ""] ?? reference);
}

function defaultValues(text: string): string {
  const fill = (part: string) => part.replace(/\$\{(?:\w+|[@*]):?[-=+]([^{}]*)\}/gu, (_reference, value: string) => value.replace(/\s+/gu, "\0"));
  return fill(fill(text));
}

function assumedValues(word: ShellWord): readonly string[] {
  if (!word.dynamic) return [word.value];
  const text = withEnvironment(word);
  const known = text.replace(/\$\{(\w+)[^{}\w][^{}]*\}/gu, (reference, name: string) => process.env[name] ?? reference);
  return [known, text].flatMap((value) => defaultValues(value).split("\0"));
}

function wordNames(word: ShellWord, homeDir: string | undefined): readonly string[] {
  if ((!word.dynamic && word.value.startsWith("~")) || word.value === "=~") return [];
  const texts = [...new Set([...assumedValues(word), word.value])];
  const choices = texts.flatMap((text) => braceChoices(text, MAX_GLOB_MATCHES) ?? [word.dynamic && !/[$`]/u.test(word.value) ? "/." : text]);
  const values = choices.flatMap((choice) => [choice, ...[...choice.matchAll(/(?:(?:^|,)[\w.-]*(?:\[[^\]]*\])?\+?=|^-[A-Za-z])([^,]*)/gu)].map((match) => match[1] ?? "")]);
  const parts = values.flatMap((value) => {
    const path = value.replace(/^@/u, "");
    const colon = path.indexOf(":");
    return colon < 0 ? [path] : [path, path.slice(0, colon), path.slice(colon + 1)];
  });
  const names = word.dynamic ? parts.flatMap(namesBehindVariable) : parts;
  const paths = names.map((name) => expandHome(name.replace(/^\/{2,}/u, "/").replace(/^~[\w.-]+(?=\/|$)/u, "~"), homeDir));
  return [...new Set(paths)].filter((path) => path !== "" && (path !== "/" || word.value === "/"));
}

const PWD_VARIABLE = /^(?:\$(?:OLD)?PWD\b|\$\{(?:OLD)?PWD\})(?=\/|$)/u;
const PWD_COMMAND = /^(?:\$\(\s*pwd(?:\s+-[LP])?\s*\)|`pwd`)(?=\/|$)/u;
const DIRECTORY_STACK = /^~(?:[+-]\d*|\d+)(?=\/|$)/u;
function unknownPathSuffix(part: string): string | undefined {
  const substitution = /\$\w+|\$\{[^{}]*\}|`[^`]*`/uy;
  let end = 0;
  for (;;) {
    if (part.startsWith("$(", end)) {
      const next = closingCommand(part, end + 2);
      if (next === undefined) break;
      end = next;
      continue;
    }
    substitution.lastIndex = end;
    if (!substitution.test(part)) break;
    end = substitution.lastIndex;
  }
  if (end === 0) return undefined;
  return /^\/+([^/*?[{$`]+(?:\/.*)?)$/su.exec(part.slice(end))?.[1];
}

function closingCommand(part: string, start: number): number | undefined {
  let depth = 1;
  for (let cursor = start; cursor < part.length; cursor += 1) {
    if (part[cursor] === "(") depth += 1;
    if (part[cursor] === ")") depth -= 1;
    if (depth === 0) return cursor + 1;
    if (depth > 3) break;
  }
  return undefined;
}

function namesBehindVariable(part: string): readonly string[] {
  const name = unknownPathSuffix(part);
  const local = part.replace(PWD_VARIABLE, ".").replace(PWD_COMMAND, ".").replace(DIRECTORY_STACK, ".");
  return [local, ...(name ? [name, `../${name}`] : [])];
}

interface NameIn {
  readonly folder: string;
  readonly name: string;
}

function climbingNames(path: string, starts: readonly string[], homeDir: string | undefined): readonly NameIn[] {
  const parts = path.split("/").filter((part) => part !== "" && part !== ".");
  const end = parts.lastIndexOf("..") + 1;
  if (end === 0) return [];
  const name = parts.slice(end).join("/");
  if (name === "" || GLOB_START.test(parts[end] ?? "")) {
    const climb = (isAbsolute(path) ? "/" : "") + parts.slice(0, end).join("/");
    return starts.map((folder) => ({ folder: resolve(folder, climb), name }));
  }
  const above = starts.flatMap((folder) => folder.split("/").map((_part, index, names) => names.slice(0, index + 1).join("/") || "/"));
  const folders = new Set([...above, ...(homeDir ? [homeDir] : [])]);
  if (/^[^/]+(?:\/[$`]|$)/u.test(name)) folders.delete("/");
  return [...folders].map((folder) => ({ folder, name }));
}

const MAX_GLOB_MATCHES = 4096;

async function expandedNames(path: string, directory: string, dynamic: boolean, hidden: boolean): Promise<readonly string[]> {
  const unknown = dynamic ? path.search(/[$`]/u) : -1;
  const known = unknown < 0 ? path : path.slice(0, path.lastIndexOf("/", unknown) + 1);
  const wildcard = known.search(GLOB_START);
  const everyLevel = known.includes("**");
  const files = wildcard < 0 || (everyLevel && !dynamic) ? undefined : await wildcardFiles(known, directory, MAX_GLOB_MATCHES, { hidden, quoted: !dynamic });
  if (files && !everyLevel) return files;
  const folder = wildcard < 0 ? known : known.slice(0, known.lastIndexOf("/", wildcard) + 1) || ".";
  return [...(files ?? []), ...(["", "/", path].includes(folder) ? [] : [folder])];
}

export async function nativeExecutableTokens(command: string, cwd: string, tmpDir: string | undefined): Promise<readonly string[]> {
  const roots = await executableRoots(cwd, tmpDir);
  const segments = extractExecutableCommandSegments(command);
  const eligible = new Set(segments.map(nativeExecutableCandidate));
  const tokens = [...new Set(segments.map((segment) => segment.argv[0]).filter((token): token is string => token !== undefined && eligible.has(token)))];
  const native = await Promise.all(tokens.map((token) => isNativeExecutableIn(token, cwd, roots)));
  return tokens.filter((_token, index) => native[index]);
}

async function executableRoots(cwd: string, tmpDir: string | undefined): Promise<readonly string[]> {
  const candidates = [cwd, ...(tmpDir && isAbsolute(tmpDir) ? [tmpDir] : [])];
  const roots = await Promise.all(candidates.map((candidate) => realpath(candidate).catch(() => undefined)));
  return roots.filter((root): root is string => root !== undefined && root !== "/");
}

async function isNativeExecutableIn(token: string, cwd: string, roots: readonly string[]): Promise<boolean> {
  if (!token.includes("/") || token.startsWith("~") || UNRESOLVED_PATH.test(token)) {
    return false;
  }
  const real = await realpath(resolve(cwd, token)).catch(() => undefined);
  if (!real || !roots.some((root) => isPathInside(root, real))) {
    return false;
  }
  const info = await stat(real).catch(() => undefined);
  if (!info?.isFile() || (info.mode & 0o111) === 0) {
    return false;
  }
  return hasNativeMagic(real);
}

async function hasNativeMagic(path: string): Promise<boolean> {
  const handle = await open(path, "r").catch(() => undefined);
  if (!handle) {
    return false;
  }
  try {
    const buffer = Buffer.alloc(4);
    const { bytesRead } = await handle.read(buffer, 0, 4, 0);
    const hex = buffer.subarray(0, bytesRead).toString("hex");
    return NATIVE_MAGIC.has(hex) || hex.startsWith("4d5a");
  } finally {
    await handle.close();
  }
}

export const SHARED_TEMP_ROOTS: readonly string[] = ["/tmp", "/private/tmp", "/var/tmp", "/private/var/tmp"];
const USER_TEMP_ROOT = /^\/(?:private\/)?var\/folders\/[^/]+\/[^/]+\/T(?:\/|$)/u;

export async function sessionScratchRoots(tmpDir: string | undefined): Promise<readonly string[]> {
  if (!tmpDir || !isAbsolute(tmpDir) || UNRESOLVED_PATH.test(tmpDir)) {
    return [];
  }
  const real = await realpath(tmpDir).catch(() => undefined);
  if (!real) {
    return [];
  }
  const belowSharedRoot = SHARED_TEMP_ROOTS.some((root) => real !== root && isPathInside(root, real));
  if (!belowSharedRoot && !USER_TEMP_ROOT.test(real)) {
    return [];
  }
  const given = resolve(tmpDir);
  return given === real ? [real] : [real, given];
}
