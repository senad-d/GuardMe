import { basename, dirname, isAbsolute, join, posix, relative, resolve, sep } from "node:path";
import { realpath } from "node:fs";
import { access, lstat, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { promisify } from "node:util";

import type { PathTarget, PolicyAction } from "./action.ts";
import { prepareShellHeredocs } from "./heredocs.ts";
import { PROJECT_BIN_PATH_ASSIGNMENT } from "./shell-words.ts";

export interface NormalizePolicyPathOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  /**
   * Set when the raw path came from shell command text, where `$VAR`,
   * backticks, and `~user` would be expanded by the shell before use. GuardMe
   * cannot resolve those statically, so such paths are treated as
   * outside-project and fall through to the default-deny/approval flow.
   */
  readonly shellExpansion?: boolean;
  /**
   * Directory relative paths resolve against when it differs from the
   * project root (`cwd`): the shell's directory after a `cd` in an inspected
   * script. The project boundary stays `cwd`.
   */
  readonly baseDirectory?: string;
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
  /** Mirrors PathTarget.discovery for targets synthesized by discovery scans. */
  readonly discovery?: boolean;
  /** Mirrors PathTarget.existenceCheck. */
  readonly existenceCheck?: boolean;
  /** Mirrors PathTarget.directoryChange. */
  readonly directoryChange?: boolean;
  /** Mirrors PathTarget.recursiveSearch and PathTarget.searchIncludesHidden. */
  readonly recursiveSearch?: boolean;
  readonly searchIncludesHidden?: boolean;
  /** Mirrors PathTarget.action: the access action this path is checked under. */
  readonly action?: PolicyAction;
}

export interface PolicyPathMatchOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  /**
   * "all" (default) includes the requested spellings for denial rules.
   * "resolved" uses only the checked destination for grant rules.
   */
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
  const projectRoot = await canonicalizeProjectRoot(requestedRoot);
  const requestedBase = options.baseDirectory === undefined ? requestedRoot : absolutePolicyPath(options.baseDirectory);
  const baseDirectory = requestedBase === requestedRoot ? projectRoot : await canonicalizeProjectRoot(requestedBase);
  const inputPath = options.shellExpansion === true ? rawPath : stripPiPathPrefix(rawPath);
  const expandedPath = expandHome(inputPath, options.homeDir);
  const hadTraversal = hasTraversalSegment(expandedPath);
  const unresolvedShellReference = options.shellExpansion === true && containsUnresolvedShellReference(expandedPath);
  const absolutePath = absolutePolicyPath(expandedPath, requestedBase);
  const canonical = await canonicalizePath(absolutePolicyPath(expandedPath, baseDirectory));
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

// Pi resolves built-in file operands lexically before passing them to the OS.
// Refuse spellings Pi rewrites rather than treating an unchecked rewrite as a grant.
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
  // Pi read may try alternate screenshot spellings if its first candidate is
  // inaccessible. Do not authorize those unverified alternatives.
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

/** Recognize procfs environment identities without consulting the filesystem. */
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

/** Match roots known to encompass procfs environments. No descendant lookup. */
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

/**
 * True when a policy pattern is anchored to an absolute or home-relative
 * location. Only anchored readOnlyPaths rules may grant outside-project
 * reads: relative and `**`-prefixed globs would otherwise match absolute
 * path candidates anywhere on disk.
 */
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
  const homeDir = resolve(options?.homeDir ?? homedir());
  const normalizedPattern = normalizePattern(pattern, normalizedPath.projectRoot, homeDir);
  const candidates = pathMatchCandidates(normalizedPath, options?.candidateScope ?? "all");
  const regex = globToRegExp(normalizedPattern);
  return {
    matched: candidates.some((candidate) => regex.test(candidate)),
    pattern,
    normalizedPattern,
    candidates,
  };
}

export function globToRegExp(pattern: string): RegExp {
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
  return new RegExp(`^${source}$`);
}

export function toPosixPath(pathValue: string): string {
  return pathValue.split(sep).join("/");
}

function normalizePattern(pattern: string, projectRoot: string, homeDir: string): string {
  const stripped = stripPiPathPrefix(pattern.trim());
  const expanded = expandHome(stripped, homeDir);
  if (isAbsolute(expanded)) {
    return toPosixPath(resolve(expanded));
  }
  if (expanded.startsWith("../") || expanded === "..") {
    return toPosixPath(resolve(projectRoot, expanded));
  }
  return toPosixPath(expanded.replace(/^\.\//, ""));
}

function pathMatchCandidates(normalizedPath: NormalizedPolicyPath, scope: "all" | "resolved"): readonly string[] {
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

// Do not use path.resolve, path.join, or the JS realpath implementation on
// the requested spelling: they can reduce parent steps before the OS follows links.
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

async function canonicalizePath(absolutePath: string): Promise<{
  readonly canonicalPath: string;
  readonly exists: boolean;
  readonly nearestExistingParent?: string;
}> {
  const missingSegments: string[] = [];
  let current = absolutePath;
  let exists = true;
  for (;;) {
    const checkedPath = await existingCanonicalPath(current);
    if (checkedPath !== undefined) {
      if (exists) {
        return { canonicalPath: checkedPath, exists: true };
      }
      if (!(await stat(checkedPath)).isDirectory()) {
        throw new Error("Missing policy path suffix has no existing directory parent.");
      }
      return {
        canonicalPath: join(checkedPath, ...missingSegments.reverse()),
        exists: false,
        nearestExistingParent: checkedPath,
      };
    }

    const parent = dirname(current);
    const leaf = basename(current);
    if (parent === current || leaf === "..") {
      throw new Error("Policy path has an unproven parent component.");
    }
    if (leaf !== ".") {
      missingSegments.push(leaf);
    }
    exists = false;
    current = parent;
  }
}

async function existingCanonicalPath(pathValue: string): Promise<string | undefined> {
  try {
    return await realpathInFilesystemOrder(pathValue);
  } catch (error) {
    if (!isMissingPathError(error)) {
      throw error;
    }
    // ENOENT alone does not distinguish an absent entry from a dangling link.
    // Inspect the last entry without following it or its trailing separators.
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

// A value written back into command text: absolute, no quotes, spaces or expansions.
const SAFE_VARIABLE_VALUE = /^\/[\w@%+=:,./-]*$/;

/**
 * Replaces `$HOME`, `$TMPDIR` and `$PWD` (bare or braced, outside single
 * quotes) with their values, so a path the shell would expand is checked as
 * the literal path it becomes. Left alone: a variable the command itself
 * names without `$` (assignment, export, unset, read, for), `$PWD` after a
 * directory change, heredoc bodies (they may be literal), and unsafe or
 * relative values.
 */
// `$(dirname "$0")`, `$(dirname -- "$0")`, `$(dirname $0)` and `${0}` forms.
const DIRNAME_OF_SCRIPT = /\$\(\s*dirname\s+(?:--\s+)?(?:"\$0"|"\$\{0\}"|\$0(?!\w)|\$\{0\})\s*\)/gu;

/**
 * Rewrites `$(dirname "$0")` in a command taken from an inspected script to
 * that script's directory, so `cd "$(dirname "$0")/.."` is checked as the
 * path it names. Only for script content: a top-level command runs as `shell
 * -c`, where `$0` is the shell, so it keeps its unresolved form there. A match
 * inside single quotes stays literal, and an unsafe directory value leaves
 * the command unchanged.
 */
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
  // Heredoc bodies stay literal; `cat > $TMPDIR/x <<'EOF'` still resolves its target.
  const heredocs = command.includes("<<") ? prepareShellHeredocs(command) : undefined;
  if (heredocs?.error) {
    return command;
  }
  const values = new Map<string, string>();
  // Only these path variables may be resolved, even when given a full process
  // environment. Reading them creates no temporary files or policy allowances.
  for (const name of ["HOME", "TMPDIR", "PWD"] as const) {
    const value = name === "PWD" ? cwd : variables[name];
    if (typeof value !== "string" || !SAFE_VARIABLE_VALUE.test(value)) continue;
    if (commandMayChangePathVariable(command, name)) continue;
    values.set(name, value);
  }
  return values.size === 0 ? command : replaceOutsideSpans(command, heredocs?.bodies ?? [], values);
}

function commandMayChangePathVariable(command: string, name: keyof StableShellVariables): boolean {
  const namesVariable = new RegExp(String.raw`(^|[^$\w{])${name}\b`).test(command);
  if (namesVariable && !(name === "TMPDIR" && onlyNarrowsTmpdir(command))) return true;
  return name === "PWD" && /(^|[\s;&|(])(cd|pushd|popd)\b/.test(command);
}

// `TMPDIR="$TMPDIR/run" npm test`: every assignment keeps TMPDIR beneath the
// session TMPDIR, so a later `$TMPDIR/x` is checked as the session TMPDIR.
// ponytail: the checked path drops the subdirectory; exact once assignments are tracked in order.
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
    // The PATH prefix is a shell startup spelling, not a path operand. Keep its project-relative form for policy.
    if (!singleQuoted && !doubleQuoted && character === "P" && command.startsWith(PROJECT_BIN_PATH_ASSIGNMENT, index) &&
      (index === 0 || /[\s;&|()]/u.test(command[index - 1] ?? ""))) {
      output += PROJECT_BIN_PATH_ASSIGNMENT;
      index += PROJECT_BIN_PATH_ASSIGNMENT.length - 1;
      continue;
    }
    if (character === "'" && !doubleQuoted) singleQuoted = !singleQuoted;
    if (character === '"' && !singleQuoted) doubleQuoted = !doubleQuoted;
    const replacement = character === "$" && !singleQuoted ? shellVariableReplacement(command, index, values) : undefined;
    if (replacement) {
      output += replacement.value;
      index += replacement.length - 1;
      continue;
    }
    output += character;
  }
  return output;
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

function isMissingPathError(error: unknown): error is NodeJS.ErrnoException {
  return typeof error === "object" && error !== null && "code" in error && (error as NodeJS.ErrnoException).code === "ENOENT";
}

function escapeRegExp(character: string): string {
  return /[\\^$+?.()|[\]{}]/.test(character) ? `\\${character}` : character;
}
