import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { realpath } from "node:fs";
import { access, lstat, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { promisify } from "node:util";

import type { FolderContents, PathTarget, PolicyAction } from "./action.ts";
import { prepareShellHeredocs } from "./heredocs.ts";
import { PROJECT_BIN_PATH_ASSIGNMENT } from "./shell-words.ts";
import { stripTrailingSlashes } from "./text-utils.ts";

export interface NormalizePolicyPathOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  readonly shellExpansion?: boolean;
  readonly baseDirectory?: string;
  readonly brokenLinkEntry?: boolean;
  readonly lookups?: PathLookups;
}

export interface PathLookups {
  readonly roots: Map<string, Promise<string>>;
  readonly entries: Map<string, Promise<string | undefined>>;
}

export interface NormalizedPolicyPath {
  readonly rawPath: string;
  readonly inputPath: string;
  readonly absolutePath: string;
  readonly canonicalPath: string;
  readonly projectRoot: string;
  readonly projectRelativePath?: string;
  readonly exists: boolean;
  readonly isInsideProject: boolean;
  readonly hadTraversal: boolean;
  readonly nearestExistingParent?: string;
  readonly discovery?: boolean;
  readonly existenceCheck?: boolean;
  readonly directoryChange?: boolean;
  readonly fileRedirect?: true;
  readonly recursiveSearch?: boolean;
  readonly searchIncludesHidden?: boolean;
  readonly action?: PolicyAction;
  readonly fromEnteredFolder?: true;
  readonly linkDoubt?: string;
  readonly loopValue?: true;
  readonly bulk?: true;
  readonly byVariable?: true;
  readonly fresh?: string;
  readonly unresolvedRedirect?: true;
  readonly contents?: FolderContents;
  readonly nameSearch?: true;
  readonly reads?: NonNullable<PathTarget["reads"]>;
}

export interface PolicyPathMatchOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  readonly candidateScope?: "all" | "resolved";
}

export interface PolicyPathMatchResult {
  readonly matched: boolean;
  readonly pattern: string;
  readonly normalizedPattern: string;
  readonly candidates: readonly string[];
}

export async function normalizePolicyPath(
  rawPath: string,
  options: NormalizePolicyPathOptions,
): Promise<NormalizedPolicyPath> {
  const requestedRoot = absolutePolicyPath(options.cwd);
  const rootOf = (folder: string) => lookedUp(options.lookups?.roots, folder, canonicalizeProjectRoot);
  const projectRoot = await rootOf(requestedRoot);
  const requestedBase = options.baseDirectory === undefined ? requestedRoot : absolutePolicyPath(options.baseDirectory);
  const baseDirectory = requestedBase === requestedRoot ? projectRoot : await rootOf(requestedBase).catch(async (error: unknown) => {
    if (!isMissingPathError(error)) throw error;
    return (await canonicalizePath(requestedBase, options.lookups)).canonicalPath;
  });
  const inputPath = options.shellExpansion === true ? rawPath : stripPiPathPrefix(rawPath);
  const expandedPath = expandHome(inputPath, options.homeDir);
  const hadTraversal = hasTraversalSegment(expandedPath);
  const unresolvedShellReference = options.shellExpansion === true && containsUnresolvedShellReference(expandedPath);
  const absolutePath = absolutePolicyPath(expandedPath, requestedBase);
  const place = absolutePolicyPath(expandedPath, baseDirectory);
  const canonical = await canonicalizePath(place, options.lookups).catch(async (error: unknown) => {
    const entry = options.brokenLinkEntry === true ? await linkEntryPath(place) : undefined;
    if (entry === undefined) throw error;
    return { canonicalPath: entry, exists: true, nearestExistingParent: undefined };
  });
  const isInsideProject = !unresolvedShellReference && isPathInside(projectRoot, canonical.canonicalPath);
  const projectRelativePath = isInsideProject ? toPosixPath(relative(projectRoot, canonical.canonicalPath) || ".") : undefined;

  return {
    rawPath,
    inputPath,
    absolutePath,
    canonicalPath: canonical.canonicalPath,
    projectRoot,
    projectRelativePath,
    exists: canonical.exists,
    isInsideProject,
    hadTraversal,
    ...(canonical.nearestExistingParent ? { nearestExistingParent: canonical.nearestExistingParent } : {}),
  };
}

const PI_UNICODE_SPACES = /[\u00A0\u2000-\u200A\u202F\u205F\u3000]/u;
const PI_WINDOWS_SHELL_PATH = /^\/(?:mnt\/|cygdrive\/)?[a-z](?:\/|$)/iu;

export async function agreesWithPiPath(path: NormalizedPolicyPath, readFallback: boolean): Promise<boolean> {
  if (PI_UNICODE_SPACES.test(path.inputPath) || path.inputPath.startsWith("file://") ||
    (process.platform === "win32" && PI_WINDOWS_SHELL_PATH.test(path.inputPath))) {
    return false;
  }
  const lexical = resolve(path.absolutePath);
  if (lexical !== path.absolutePath) {
    const checked = await canonicalizePath(lexical);
    if (checked.canonicalPath !== path.canonicalPath || checked.exists !== path.exists) {
      return false;
    }
  }
  if (readFallback && (lexical.normalize("NFD") !== lexical || lexical.includes("'") || / (?:AM|PM)\./iu.test(lexical))) {
    try {
      await access(lexical);
    } catch {
      return false;
    }
  }
  return true;
}

export function pathTargetFromNormalizedPath(normalizedPath: NormalizedPolicyPath): PathTarget {
  return {
    kind: "path",
    raw: normalizedPath.rawPath,
    absolutePath: normalizedPath.absolutePath,
    canonicalPath: normalizedPath.canonicalPath,
    projectRoot: normalizedPath.projectRoot,
    projectRelativePath: normalizedPath.projectRelativePath,
    exists: normalizedPath.exists,
    isInsideProject: normalizedPath.isInsideProject,
    hadTraversal: normalizedPath.hadTraversal,
  };
}

export function namedPart(rawPath: string, { absolutePath = rawPath, projectRoot = "" }: Pick<PathTarget, "absolutePath" | "projectRoot">): string {
  return isAbsolute(rawPath) && projectRoot !== "" && isPathInside(projectRoot, absolutePath) ? toPosixPath(relative(projectRoot, absolutePath)) : rawPath;
}

export function stripPiPathPrefix(pathValue: string): string {
  return pathValue.startsWith("@") ? pathValue.slice(1) : pathValue;
}

export function expandHome(pathValue: string, homeDir = homedir()): string {
  if (pathValue === "~" || pathValue.startsWith(`~${sep}`) || pathValue.startsWith("~/")) {
    return `${absolutePolicyPath(homeDir)}${pathValue.slice(1)}`;
  }
  return pathValue;
}

const PROC_PROCESS = /^(?:\d+|self|thread-self)$/u;
const PROC_THREAD = /^\d+$/u;

function procPathComponents(absolute: string): readonly string[] {
  return absolute.split("/").filter((part) => part !== "" && part !== ".");
}

export function isProcessEnvironmentPath(pathValue: string): boolean {
  const input = stripPiPathPrefix(pathValue);
  if (!input.startsWith("/")) {
    return false;
  }
  const parts = procPathComponents(input);
  if (parts[0] !== "proc" || !PROC_PROCESS.test(parts[1] ?? "")) {
    return false;
  }
  if (parts.length === 3) {
    return parts[2] === "environ";
  }
  return parts.length === 5 && parts[2] === "task" && PROC_THREAD.test(parts[3] ?? "") && parts[4] === "environ";
}

const PATTERN_CHARACTERS = /[*?[]/u;
const PROC_ENVIRONMENT_SHAPES: readonly (readonly string[])[] = [["proc", "\0pid", "environ"], ["proc", "\0pid", "task", "\0tid", "environ"]];

function nameRegExp(pattern: string): RegExp {
  let source = "";
  let index = 0;
  while (index < pattern.length) {
    const character = pattern[index] ?? "";
    const end = character === "[" ? pattern.indexOf("]", index + 2) : -1;
    if (character === "*") source += ".*";
    else if (character === "?") source += ".";
    else if (end > 0) source += nameCharacterClass(pattern.slice(index + 1, end));
    else source += character.replace(/[.*+?^${}()|[\]\\]/gu, String.raw`\$&`);
    index = end > 0 ? end + 1 : index + 1;
  }
  return new RegExp(`^${source}$`, "u");
}

function nameCharacterClass(body: string): string {
  const negated = body.startsWith("!") || body.startsWith("^");
  const escaped = (negated ? body.slice(1) : body).replace(/[\\\]^]/gu, String.raw`\$&`);
  return `[${negated ? "^" : ""}${escaped}]`;
}

function digitFills(pattern: string): readonly string[] {
  let fills = [""];
  let index = 0;
  while (index < pattern.length) {
    const character = pattern[index] ?? "";
    const end = character === "[" ? pattern.indexOf("]", index + 2) : -1;
    let choices = [character];
    if (character === "*") choices = ["", "1"];
    else if (character === "?") choices = ["1"];
    else if (end > 0) {
      const set = nameRegExp(pattern.slice(index, end + 1));
      choices = [[..."0123456789"].find((digit) => set.test(digit)) ?? "x"];
    }
    fills = fills.flatMap((fill) => choices.map((choice) => fill + choice)).slice(0, 64);
    index = end > 0 ? end + 1 : index + 1;
  }
  return fills.filter((fill) => PROC_THREAD.test(fill));
}

function nameCanBe(pattern: string, part: string): boolean {
  const literal = !PATTERN_CHARACTERS.test(pattern);
  if (part === "\0pid") return literal ? PROC_PROCESS.test(pattern) : ["self", "thread-self", ...digitFills(pattern)].some((name) => nameRegExp(pattern).test(name));
  if (part === "\0tid") return literal ? PROC_THREAD.test(pattern) : digitFills(pattern).some((name) => nameRegExp(pattern).test(name));
  return literal ? pattern === part : nameRegExp(pattern).test(part);
}

function namesCanBe(patterns: readonly string[], parts: readonly string[]): boolean {
  const [pattern, ...rest] = patterns;
  if (pattern === undefined) return parts.length === 0;
  if (pattern === "**") return namesCanBe(rest, parts) || (parts.length > 0 && namesCanBe(patterns, parts.slice(1)));
  const [part, ...others] = parts;
  return part !== undefined && nameCanBe(pattern, part) && namesCanBe(rest, others);
}

export function mayBeProcessEnvironmentPath(pathValue: string): boolean {
  if (isProcessEnvironmentPath(pathValue)) return true;
  const input = stripPiPathPrefix(pathValue);
  if (!input.startsWith("/") || !PATTERN_CHARACTERS.test(input)) return false;
  const names = procPathComponents(posix.normalize(input));
  return PROC_ENVIRONMENT_SHAPES.some((shape) => namesCanBe(names, shape));
}

export function isProcessEnvironmentSearchRoot(pathValue: string): boolean {
  const input = stripPiPathPrefix(pathValue);
  if (!input.startsWith("/")) {
    return false;
  }
  const parts = procPathComponents(posix.normalize(input));
  if (parts.length === 0) {
    return true;
  }
  if (parts[0] !== "proc") {
    return false;
  }
  if (parts.length === 1) {
    return true;
  }
  return PROC_PROCESS.test(parts[1] ?? "") && (parts.length === 2 ||
    (parts[2] === "task" && (parts.length === 3 || (parts.length === 4 && PROC_THREAD.test(parts[3] ?? "")))));
}

export function isAnchoredPolicyPathPattern(pattern: string): boolean {
  const stripped = stripPiPathPrefix(pattern.trim());
  return stripped.startsWith("~") || isAbsolute(stripped);
}

export function isPathInside(parentPath: string, childPath: string): boolean {
  const parent = resolve(parentPath);
  const child = resolve(childPath);
  const childRelative = relative(parent, child);
  return childRelative === "" || (!childRelative.startsWith("..") && !isAbsolute(childRelative));
}

export function matchPolicyPathPattern(
  pattern: string,
  normalizedPath: NormalizedPolicyPath,
  options?: Partial<PolicyPathMatchOptions>,
): PolicyPathMatchResult {
  const normalizedPattern = normalizePattern(pattern, normalizedPath.projectRoot, options?.homeDir ?? homedir());
  const candidates = pathMatchCandidates(normalizedPath, options?.candidateScope ?? "all");
  const regex = globToRegExp(normalizedPattern);
  return {
    matched: candidates.some((candidate) => regex.test(candidate)),
    pattern,
    normalizedPattern,
    candidates,
  };
}

export function policyPatternMatcher(patterns: readonly string[], projectRoot: string, homeDir = homedir()): (candidates: readonly string[]) => boolean {
  const normalized = [...new Set(patterns.map((pattern) => normalizePattern(pattern, projectRoot, homeDir)))];
  const union = (list: readonly string[]) => list.length === 0 ? undefined : new RegExp(list.map((pattern) => `(?:${globToRegExp(pattern).source})`).join("|"));
  const rooted = normalized.filter((pattern) => pattern.startsWith("/"));
  const anywhere = union(normalized.filter((pattern) => !pattern.startsWith("/")));
  const underRoots = union(rooted);
  const roots = [...new Set(rooted.map((pattern) => stripTrailingSlashes(pattern.slice(0, pattern.search(/[*?]|$/u)))))];
  return (candidates) => candidates.some((candidate) => anywhere?.test(candidate) === true ||
    (underRoots !== undefined && candidate.startsWith("/") && roots.some((root) => candidate.startsWith(root)) && underRoots.test(candidate)));
}

export function namesRulePath(pattern: string, path: NormalizedPolicyPath): boolean {
  const { matched, normalizedPattern, candidates } = matchPolicyPathPattern(pattern, path);
  if (!isAnchoredPolicyPathPattern(pattern)) return matched && path.exists;
  if (matched || /\s/u.test(path.rawPath)) return matched;
  const [start = ""] = normalizedPattern.split(/[*?]/u, 1);
  const rule = globToRegExp(normalizedPattern);
  return candidates.some((candidate) => candidate.lastIndexOf(start) > 0 && rule.test(candidate.slice(candidate.lastIndexOf(start))));
}

export function holdsRulePath(pattern: string, path: NormalizedPolicyPath, reads?: PathTarget["reads"]): boolean {
  if (!isAnchoredPolicyPathPattern(pattern)) return path.exists && matchPolicyPathPattern(pattern, anyChildOfPolicyPath(path)).matched;
  const { normalizedPattern, candidates } = matchPolicyPathPattern(pattern, path);
  const place = (normalizedPattern.split("/**", 1)[0] ?? "").split("/");
  return candidates.some((candidate) => {
    let end = candidate.length;
    while (candidate[end - 1] === "/") end -= 1;
    const folder = candidate.slice(0, end);
    const depth = folder.split("/").length;
    if (path.searchIncludesHidden === false && place.slice(depth).some((name) => name.startsWith("."))) return false;
    const below = place.slice(depth).join("/");
    if (reads && below !== "" && !/[*?[{]/u.test(below) && !(normalizedPattern.includes("/**") ? reads.folder(below) : reads.file(below))) return false;
    return globToRegExp(place.slice(0, depth).join("/")).test(folder);
  });
}

export function anyChildOfPolicyPath(path: NormalizedPolicyPath): NormalizedPolicyPath {
  const child = (folder: string) => `${folder}/\0`;
  return {
    ...path,
    inputPath: "",
    absolutePath: child(path.absolutePath),
    canonicalPath: child(path.canonicalPath),
    ...(path.projectRelativePath ? { projectRelativePath: child(path.projectRelativePath) } : {}),
  };
}

const COMPILED_GLOBS = new Map<string, RegExp>();

export function globToRegExp(pattern: string): RegExp {
  const known = COMPILED_GLOBS.get(pattern);
  if (known) return known;
  const normalized = toPosixPath(pattern);
  let source = "";
  for (let index = 0; index < normalized.length; index += 1) {
    const character = normalized[index];
    const next = normalized[index + 1];
    const afterNext = normalized[index + 2];

    if (character === "*" && next === "*" && afterNext === "/") {
      source += "(?:.*/)?";
      index += 2;
      continue;
    }
    if (character === "*" && next === "*") {
      source += ".*";
      index += 1;
      continue;
    }
    if (character === "*") {
      source += "[^/]*";
      continue;
    }
    if (character === "?") {
      source += "[^/]";
      continue;
    }
    source += escapeRegExp(character);
  }
  const compiled = new RegExp(`^${source}$`);
  if (COMPILED_GLOBS.size >= 4096) COMPILED_GLOBS.clear();
  COMPILED_GLOBS.set(pattern, compiled);
  return compiled;
}

export function toPosixPath(pathValue: string): string {
  return sep === "/" ? pathValue : pathValue.split(sep).join("/");
}

const NORMALIZED_PATTERNS = new Map<string, string>();

function normalizePattern(pattern: string, projectRoot: string, homeDir: string): string {
  const key = `${homeDir}\0${projectRoot}\0${pattern}`;
  const known = NORMALIZED_PATTERNS.get(key);
  if (known !== undefined) return known;
  const normalized = normalizedPatternText(pattern, projectRoot, homeDir);
  if (NORMALIZED_PATTERNS.size >= 4096) NORMALIZED_PATTERNS.clear();
  NORMALIZED_PATTERNS.set(key, normalized);
  return normalized;
}

function normalizedPatternText(pattern: string, projectRoot: string, homeDir: string): string {
  const stripped = stripPiPathPrefix(pattern.trim());
  const expanded = expandHome(stripped, resolve(homeDir));
  if (isAbsolute(expanded)) {
    return toPosixPath(resolve(expanded));
  }
  if (expanded.startsWith("../") || expanded === "..") {
    return toPosixPath(resolve(projectRoot, expanded));
  }
  return toPosixPath(expanded.replace(/^\.\//, ""));
}

const MATCH_CANDIDATES = { all: new WeakMap<NormalizedPolicyPath, readonly string[]>(), resolved: new WeakMap<NormalizedPolicyPath, readonly string[]>() };

function pathMatchCandidates(normalizedPath: NormalizedPolicyPath, scope: "all" | "resolved"): readonly string[] {
  const known = MATCH_CANDIDATES[scope].get(normalizedPath);
  if (known) return known;
  const candidates = listedMatchCandidates(normalizedPath, scope);
  MATCH_CANDIDATES[scope].set(normalizedPath, candidates);
  return candidates;
}

function listedMatchCandidates(normalizedPath: NormalizedPolicyPath, scope: "all" | "resolved"): readonly string[] {
  const candidates = new Set<string>();
  candidates.add(toPosixPath(normalizedPath.canonicalPath));
  if (normalizedPath.projectRelativePath) {
    candidates.add(normalizedPath.projectRelativePath);
  }
  if (scope === "all") {
    candidates.add(toPosixPath(normalizedPath.absolutePath));
    candidates.add(toPosixPath(resolve(normalizedPath.absolutePath)));
    if (normalizedPath.inputPath !== "") {
      candidates.add(toPosixPath(normalizedPath.inputPath));
      candidates.add(toPosixPath(normalizedPath.rawPath));
    }
  }
  return [...candidates];
}

const realpathInFilesystemOrder = promisify(realpath.native);

function absolutePolicyPath(operand: string, base = process.cwd()): string {
  if (isAbsolute(operand)) {
    return operand;
  }
  const separator = base.endsWith(sep) ? "" : sep;
  return `${base}${separator}${operand}`;
}

async function canonicalizeProjectRoot(cwd: string): Promise<string> {
  const canonical = await realpathInFilesystemOrder(cwd);
  if (!(await stat(canonical)).isDirectory()) {
    throw new Error("Policy base must be an existing directory.");
  }
  return canonical;
}

function lookedUp<Value>(known: Map<string, Promise<Value>> | undefined, path: string, find: (path: string) => Promise<Value>): Promise<Value> {
  const found = known?.get(path) ?? find(path);
  known?.set(path, found);
  return found;
}

async function canonicalizePath(absolutePath: string, lookups?: PathLookups): Promise<{
  readonly canonicalPath: string;
  readonly exists: boolean;
  readonly nearestExistingParent?: string;
}> {
  const missingSegments: string[] = [];
  let current = absolutePath;
  let exists = true;
  let missing: string | undefined;
  for (;;) {
    const isBelowMissing = missing !== undefined && current.length >= missing.length;
    const checkedPath = isBelowMissing ? undefined : await lookedUp(lookups?.entries, current, existingCanonicalPath);
    if (checkedPath !== undefined) {
      return exists ? { canonicalPath: checkedPath, exists: true } : withMissingSuffix(checkedPath, missingSegments);
    }

    const { parent, leaf } = missingPathPart(current);
    if (leaf !== ".") missingSegments.push(leaf);
    if (exists && lookups) missing = await firstMissingFolder(current, lookups);
    exists = false;
    current = parent;
  }
}

function missingPathPart(current: string) {
  const parent = dirname(current);
  const leaf = basename(current);
  if (parent === current || leaf === "..") throw new Error("Policy path has an unproven parent component.");
  return { parent, leaf };
}

async function withMissingSuffix(parent: string, missingSegments: string[]) {
  if (!(await stat(parent)).isDirectory()) {
    throw new Error("Missing policy path suffix has no existing directory parent.");
  }
  missingSegments.reverse();
  return { canonicalPath: join(parent, ...missingSegments), exists: false, nearestExistingParent: parent };
}

async function firstMissingFolder(path: string, { entries }: PathLookups): Promise<string> {
  const folders = [path];
  for (let folder = dirname(path); folder !== folders.at(-1); folder = dirname(folder)) folders.push(folder);
  for (const folder of folders.reverse()) {
    if (await lookedUp(entries, folder, existingCanonicalPath) === undefined) return folder;
  }
  return path;
}

async function linkEntryPath(pathValue: string): Promise<string | undefined> {
  const leaf = basename(pathValue);
  if (pathValue.endsWith(sep) || leaf === "." || leaf === "..") return undefined;
  try {
    return (await lstat(pathValue)).isSymbolicLink() ? join(await realpathInFilesystemOrder(dirname(pathValue)), leaf) : undefined;
  } catch {
    return undefined;
  }
}

async function existingCanonicalPath(pathValue: string): Promise<string | undefined> {
  try {
    return await realpathInFilesystemOrder(pathValue);
  } catch (error) {
    if (!isMissingPathError(error)) {
      throw error;
    }
    const leaf = basename(pathValue);
    const entry = leaf ? absolutePolicyPath(leaf, dirname(pathValue)) : pathValue;
    try {
      await lstat(entry);
    } catch (entryError) {
      if (isMissingPathError(entryError)) {
        return undefined;
      }
      throw entryError;
    }
    throw error;
  }
}

function hasTraversalSegment(pathValue: string): boolean {
  return pathValue.split(/[\\/]+/).includes("..");
}

export interface StableShellVariables {
  readonly HOME?: string;
  readonly TMPDIR?: string;
  readonly PWD?: string;
}

const SAFE_VARIABLE_VALUE = /^\/[\w@%+=:,./-]*$/;

const DIRNAME_OF_SCRIPT = /\$\(\s*dirname\s+(?:--\s+)?(?:"\$0"|"\$\{0\}"|\$0(?!\w)|\$\{0\})\s*\)/gu;

export function resolveScriptDirnameZero(command: string, scriptDirectory: string): string {
  if (!command.includes("dirname") || !SAFE_VARIABLE_VALUE.test(scriptDirectory)) {
    return command;
  }
  return command.replace(DIRNAME_OF_SCRIPT, (match: string, offset: number) => (isInsideSingleQuotes(command, offset) ? match : scriptDirectory));
}

export function isInsideSingleQuotes(command: string, offset: number): boolean {
  let singleQuoted = false;
  let doubleQuoted = false;
  for (const character of command.slice(0, offset)) {
    if (character === "'" && !doubleQuoted) {
      singleQuoted = !singleQuoted;
    } else if (character === '"' && !singleQuoted) {
      doubleQuoted = !doubleQuoted;
    }
  }
  return singleQuoted;
}

export function expandStableShellVariables(command: string, variables: StableShellVariables, cwd = variables.PWD): string {
  if (!command.includes("$")) {
    return command;
  }
  const heredocs = command.includes("<<") ? prepareShellHeredocs(command) : undefined;
  if (heredocs?.error) {
    return command;
  }
  const values = new Map<string, string>();
  for (const name of ["HOME", "TMPDIR", "PWD"] as const) {
    const value = name === "PWD" ? cwd : variables[name];
    if (typeof value !== "string" || !SAFE_VARIABLE_VALUE.test(value)) continue;
    if (commandMayChangePathVariable(command, name)) continue;
    values.set(name, value);
  }
  return values.size === 0 ? command : replaceOutsideSpans(command, heredocs?.bodies ?? [], values);
}

const ASSIGNS_HOME = /(?:^|[\s;&|("'`])HOME(?:\[\w+\])?\+?=/u;
const UPDATES_HOME = /\b(?:declare|export|for|getopts|local|mapfile|printf|read|readarray|select|typeset|unset)\b[^\n;|&]*[\s"']HOME\b/u;
const HOME_TILDE = /(?<=^|[\s;&|({,:<>"'`]|(?<!\bHOME\+?)=)~(?=$|[\s;&|)},:/"'`])/gu;

export function hideChangedHome(command: string): string {
  return ASSIGNS_HOME.test(command) || UPDATES_HOME.test(command) ? command.replace(HOME_TILDE, () => "$HOME") : command;
}

function commandMayChangePathVariable(command: string, name: keyof StableShellVariables): boolean {
  const namesVariable = new RegExp(String.raw`(^|[^$\w{])${name}\b`).test(command);
  if (namesVariable && !(name === "TMPDIR" && onlyNarrowsTmpdir(command))) return true;
  return name === "PWD" && /(^|[\s;&|(])(cd|pushd|popd)\b/.test(command);
}

function onlyNarrowsTmpdir(command: string): boolean {
  const names = command.match(/(^|[^$\w{])TMPDIR\b/gu) ?? [];
  const narrowing = command.match(/(^|[^$\w{])TMPDIR=(?:"\$(?:\{TMPDIR\}|TMPDIR)\/[^"$`]*"|\$(?:\{TMPDIR\}|TMPDIR)\/[^\s"'$`;&|()]*)/gu) ?? [];
  return narrowing.length === names.length && narrowing.every((assignment) => !assignment.split(/[/"]/u).includes(".."));
}

function replaceOutsideSpans(command: string, spans: readonly { readonly start: number; readonly end: number }[], values: ReadonlyMap<string, string>): string {
  let output = "";
  let offset = 0;
  for (const span of [...spans].sort((left, right) => left.start - right.start)) {
    output += replaceShellVariables(command.slice(offset, span.start), values) + command.slice(span.start, span.end);
    offset = span.end;
  }
  return output + replaceShellVariables(command.slice(offset), values);
}

function replaceShellVariables(command: string, values: ReadonlyMap<string, string>): string {
  let output = "";
  let singleQuoted = false;
  let doubleQuoted = false;
  for (let index = 0; index < command.length; index += 1) {
    const character = command[index] ?? "";
    if (character === "\\" && !singleQuoted) {
      output += command.slice(index, index + 2);
      index += 1;
      continue;
    }
    if (startsProjectBinAssignment(command, index, singleQuoted || doubleQuoted)) {
      output += PROJECT_BIN_PATH_ASSIGNMENT;
      index += PROJECT_BIN_PATH_ASSIGNMENT.length - 1;
      continue;
    }
    const replacement = character === "$" && !singleQuoted ? shellVariableReplacement(command, index, values) : undefined;
    if (isShellQuoteBoundary(character, '"', singleQuoted)) doubleQuoted = !doubleQuoted;
    if (isShellQuoteBoundary(character, "'", doubleQuoted)) singleQuoted = !singleQuoted;
    if (replacement) {
      output += replacement.value;
      index += replacement.length - 1;
      continue;
    }
    output += character;
  }
  return output;
}

function isShellQuoteBoundary(character: string, quote: string, insideOtherQuote: boolean): boolean {
  return !insideOtherQuote && character === quote;
}

function startsProjectBinAssignment(command: string, index: number, quoted: boolean): boolean {
  return !quoted && command.startsWith(PROJECT_BIN_PATH_ASSIGNMENT, index) && (index === 0 || /[\s;&|()]/u.test(command[index - 1] ?? ""));
}

function shellVariableReplacement(
  command: string,
  offset: number,
  values: ReadonlyMap<string, string>,
): { readonly value: string; readonly length: number } | undefined {
  const match = /^\$(?:\{(\w+)\}|(\w+))/.exec(command.slice(offset));
  if (!match) return undefined;
  const value = values.get(match[1] ?? match[2] ?? "");
  return value === undefined ? undefined : { value, length: match[0].length };
}

function containsUnresolvedShellReference(pathValue: string): boolean {
  return pathValue.includes("$") || pathValue.includes("`") || pathValue.startsWith("~");
}

export function isPathPermissionError(error: unknown): error is NodeJS.ErrnoException {
  if (typeof error !== "object" || error === null || !("code" in error)) return false;
  return error.code === "EACCES" || error.code === "EPERM";
}

function isMissingPathError(error: unknown): error is NodeJS.ErrnoException {
  return typeof error === "object" && error !== null && "code" in error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

function escapeRegExp(character: string): string {
  return /[\\^$+?.()|[\]{}]/.test(character) ? `\\${character}` : character;
}
