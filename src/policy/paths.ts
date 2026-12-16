import { dirname, isAbsolute, join, parse, posix, relative, resolve, sep } from "node:path";
import type { Stats } from "node:fs";
import { lstat, readdir, readlink, realpath, stat, statfs } from "node:fs/promises";
import { homedir } from "node:os";

import type { PathTarget, PolicyAction } from "./action.ts";
import { prepareShellHeredocs } from "./heredocs.ts";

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
  /** Physical directory entry, when the final component is a symlink. */
  readonly finalSymlinkPath?: string;
  readonly projectRoot: string;
  readonly projectRelativePath?: string;
  readonly exists: boolean;
  readonly isInsideProject: boolean;
  readonly hadTraversal: boolean;
  /** False for evaluator identities retained only for deny-direction matching. */
  readonly identityVerified?: boolean;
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

export type MappedPathTarget = PathTarget & Pick<NormalizedPolicyPath, "finalSymlinkPath">;

export interface PolicyPathMatchOptions {
  readonly cwd: string;
  readonly homeDir?: string;
  /**
   * "all" (default) also matches the original path and is for deny rules.
   * "resolved" matches only the canonical and project-relative identities.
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
  // Tokenization does not say whether a leading tilde was quoted or escaped.
  if (options.shellExpansion && rawPath.startsWith("~")) {
    throw new Error("Cannot verify a shell operand with an ambiguous leading tilde.");
  }
  const projectRoot = await canonicalizeProjectRoot(options.cwd);
  const inputPath = options.shellExpansion ? rawPath : stripPiPathPrefix(rawPath.trim());
  const homeDir = options.homeDir ?? homedir();
  const expandedPath = expandHome(inputPath, homeDir);
  const baseSpelling = options.baseDirectory ?? options.cwd;
  const absolutePath = absoluteSpelling(expandedPath, absoluteSpelling(baseSpelling));
  const hadTraversal = hasTraversalSegment(absolutePath);
  const unresolvedShellReference = options.shellExpansion === true && containsUnresolvedShellReference(expandedPath);
  const base = !isAbsolute(expandedPath) && options.baseDirectory !== undefined
    ? await canonicalizeProjectRoot(options.baseDirectory)
    : projectRoot;
  const resolutionPath = expandedPath === inputPath
    ? absoluteSpelling(expandedPath, base)
    : expandHome(inputPath, await canonicalizeProjectRoot(homeDir));
  const canonical = await canonicalizePath(resolutionPath, true);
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
    ...(canonical.finalSymlinkPath ? { finalSymlinkPath: canonical.finalSymlinkPath } : {}),
    isInsideProject,
    hadTraversal,
    ...(canonical.nearestExistingParent ? { nearestExistingParent: canonical.nearestExistingParent } : {}),
  };
}

export function pathTargetFromNormalizedPath(normalizedPath: NormalizedPolicyPath): MappedPathTarget {
  return {
    kind: "path",
    raw: normalizedPath.rawPath,
    absolutePath: normalizedPath.absolutePath,
    canonicalPath: normalizedPath.canonicalPath,
    ...(normalizedPath.finalSymlinkPath ? { finalSymlinkPath: normalizedPath.finalSymlinkPath } : {}),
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
  if (pathValue === "~") {
    return absoluteSpelling(homeDir);
  }
  if (pathValue.startsWith(`~${sep}`) || pathValue.startsWith("~/")) {
    return `${absoluteSpelling(homeDir)}${sep}${pathValue.slice(2)}`;
  }
  return pathValue;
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
  return childRelative !== ".." && !childRelative.startsWith(`..${sep}`) && !isAbsolute(childRelative);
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
  const candidates = new Set([toPosixPath(normalizedPath.canonicalPath)]);
  if (normalizedPath.projectRelativePath) {
    candidates.add(normalizedPath.projectRelativePath);
  }
  if (scope === "all") {
    candidates.add(toPosixPath(normalizedPath.absolutePath));
    candidates.add(toPosixPath(resolve(normalizedPath.absolutePath)));
    if (normalizedPath.finalSymlinkPath) {
      candidates.add(toPosixPath(normalizedPath.finalSymlinkPath));
      if (isPathInside(normalizedPath.projectRoot, normalizedPath.finalSymlinkPath)) {
        candidates.add(toPosixPath(relative(normalizedPath.projectRoot, normalizedPath.finalSymlinkPath)));
      }
    }
    if (normalizedPath.inputPath !== "") {
      candidates.add(toPosixPath(normalizedPath.inputPath));
      candidates.add(toPosixPath(normalizedPath.rawPath));
    }
  }
  return [...candidates];
}

export async function canonicalizeProjectRoot(cwd: string): Promise<string> {
  const root = await canonicalizePath(absoluteSpelling(cwd), false);
  requireDirectory(root.info);
  return root.canonicalPath;
}

function absoluteSpelling(path: string, base?: string): string {
  const nativePath = sep === "/" ? path : path.replaceAll("/", sep);
  return isAbsolute(nativePath) ? nativePath : `${base ?? process.cwd()}${sep}${nativePath}`;
}

type CanonicalPath =
  | { readonly canonicalPath: string; readonly exists: true; readonly info: Stats; readonly nearestExistingParent?: never; readonly finalSymlinkPath?: string }
  | { readonly canonicalPath: string; readonly exists: false; readonly info?: never; readonly nearestExistingParent: string; readonly finalSymlinkPath?: never };

// Follow each component before interpreting the next one. Only the original
// operand (not a link destination or a base) may have a missing suffix.
async function canonicalizePath(absolutePath: string, allowMissing: boolean, links = { remaining: 40 }): Promise<CanonicalPath> {
  const { root } = parse(absolutePath);
  const components = absolutePath.slice(root.length).split(sep).filter(Boolean);
  let current = sep === "/" ? root : await realpath(root);
  let finalSymlinkPath: string | undefined;
  let info = await lstat(current);
  for (const [index, component] of components.entries()) {
    requireDirectory(info);
    if (component === ".") continue;
    if (component === "..") {
      current = dirname(current);
      info = await lstat(current);
      requireDirectory(info);
      continue;
    }

    const entry = join(current, component);
    const entryInfo = await lstat(entry).catch((error: unknown) => {
      if (allowMissing && isMissingPathError(error)) return undefined;
      throw error;
    });
    if (!entryInfo) return missingSuffix(current, components.slice(index));
    await requireExactEntrySpelling(current, component, info, entryInfo);
    const symbolicLink = entryInfo.isSymbolicLink();
    if (symbolicLink && index === components.length - 1) finalSymlinkPath = entry;
    const resolved = symbolicLink
      ? await followLink(entry, current, links)
      : { canonicalPath: entry, info: entryInfo };
    current = resolved.canonicalPath;
    info = resolved.info;
  }
  if (absolutePath.endsWith(sep)) requireDirectory(info);
  return { canonicalPath: current, exists: true, info, finalSymlinkPath };
}

const PROCFS_SUPER_MAGIC = 0x9fa0;

// A successful lookup can also be a case-folded or otherwise aliased name.
// Read only this parent's names; never descend to resolve an alias.
async function requireExactEntrySpelling(parent: string, component: string, parentInfo: Stats, entryInfo: Stats): Promise<void> {
  const entries = await readdir(parent);
  if (entries.includes(component)) return;

  // Linux procfs looks up numeric thread directories that it does not list.
  // Trust only a successful directory lookup with a canonical decimal name on
  // the same procfs device as the verified /proc parent.
  if (process.platform === "linux" && parent === "/proc" && /^[1-9][0-9]*$/u.test(component)
    && entryInfo.isDirectory() && entryInfo.dev === parentInfo.dev) {
    const filesystem = await statfs(parent);
    if (filesystem.type === PROCFS_SUPER_MAGIC) return;
  }
  throw new Error("Could not verify the exact spelling of a policy path component.");
}

async function followLink(entry: string, parent: string, links: { remaining: number }): Promise<{ canonicalPath: string; info: Stats }> {
  if (links.remaining === 0) throw new Error("Too many symbolic links in policy path.");
  links.remaining -= 1;
  const destination = absoluteSpelling(await readlink(entry), parent);
  const resolved = await canonicalizePath(destination, false, links);
  // Some filesystem links do not behave like textual link destinations.
  const actual = await stat(entry);
  if (!resolved.exists || resolved.info.dev !== actual.dev || resolved.info.ino !== actual.ino) {
    throw new Error("Symbolic link target could not be verified.");
  }
  return resolved;
}

function requireDirectory(info: Stats | undefined): void {
  if (!info?.isDirectory()) throw new Error("Policy path requires an existing directory.");
}

function missingSuffix(parent: string, suffix: readonly string[]): CanonicalPath {
  if (suffix.includes("..") || suffix.includes(".")) {
    throw new Error("Cannot resolve dot components after a missing path component.");
  }
  return { canonicalPath: join(parent, ...suffix), exists: false, nearestExistingParent: parent };
}

/** Recognize Linux process and thread environment names without filesystem access. */
export function isProcessEnvironmentPath(path: string): boolean {
  const spelling = stripPiPathPrefix(path);
  if (!spelling.startsWith("/")) return false;
  const [mount, processId, ...tail] = posix.normalize(spelling).split("/").filter(Boolean);
  if (mount !== "proc" || !processId || !/^(?:[0-9]+|self|thread-self)$/u.test(processId)) return false;
  if (tail.length === 1) return tail[0] === "environ";
  return tail.length === 3 && tail[0] === "task" && /^[0-9]+$/u.test(tail[1] ?? "") && tail[2] === "environ";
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
