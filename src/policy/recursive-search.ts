import { opendir, readdir, readlink, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";

import type { MergedGuardMePolicyConfig, SourcedGuardMePathRule } from "../config/merge-policy.ts";
import type { FolderContents, PathTarget, PolicyAction } from "./action.ts";
import type { ExecutableCommandSegment } from "./commands.ts";
import { isGrepRecursiveFlag, splitGrepArgs } from "./grep-args.ts";
import { expandHome, isPathInside, toPosixPath } from "./paths.ts";
import { secretNaming } from "./sensitive-paths.ts";
import { braceChoices, wildcardFiles } from "./shell-patterns.ts";
import { stripTrailingSlashes } from "./text-utils.ts";
import type { TreePlan, WalkedTreePlan } from "./utility-access.ts";

export interface RecursiveSearchRoot {
  readonly raw: string;
  readonly includesHidden: boolean;
  readonly skipsIgnored?: boolean;
  readonly reads?: SearchedNames;
}

export interface SearchedNames {
  readonly folder: (relativePath: string) => boolean;
  readonly file: (relativePath: string) => boolean;
}

const GREP_FAMILY = new Set(["grep", "ggrep", "rg"]);
const RG_HIDDEN_FLAGS = new Set(["--hidden", "-.", "-uu", "-uuu"]);
export const GLOB_START = /[*?[{]/u;

export function recursiveSearchRoots(segments: readonly ExecutableCommandSegment[]): readonly RecursiveSearchRoot[] {
  const roots: RecursiveSearchRoot[] = [];
  for (const segment of segments) {
    const command = basename(segment.commandName ?? "");
    if (!GREP_FAMILY.has(command)) {
      continue;
    }
    const args = segment.argv.slice(1);
    const isRg = command === "rg";
    const { operands, options } = splitGrepArgs(args, isRg);
    if (!isRg && !options.some(isGrepRecursiveFlag)) continue;
    const names = nameOptions(args);
    const includesHidden = !isRg || options.some((arg) => RG_HIDDEN_FLAGS.has(arg));
    const skipsIgnored = isRg && !args.some((arg) => /^(?:-[a-zA-Z]*u|--unrestricted$|--no-ignore|--ignore-file|--no-config$)/u.test(arg));
    const paths = operands.length === 0 ? ["."] : operands.filter((operand) => operand !== "-");
    for (const raw of paths) roots.push({ raw, includesHidden, skipsIgnored, reads: searchedNames({ ...names, includesHidden }) });
  }
  return roots;
}

interface NameOptions {
  readonly wanted: readonly string[];
  readonly skipped: readonly string[];
  readonly includesHidden?: boolean;
}

const NAME_OPTION = /^(?:(--include|--exclude|--exclude-dir|--i?glob)(?:=(.*))?|(-g)(.+)?)$/su;

function nameOptions(args: readonly string[]): NameOptions {
  const wanted: string[] = [];
  let skipped: string[] = [];
  for (let index = 0; index < args.length && args[index] !== "--"; index += 1) {
    const [, long, longValue, short, shortValue] = NAME_OPTION.exec(args[index] ?? "") ?? [];
    const option = long ?? short;
    if (option === undefined) continue;
    let glob = longValue ?? shortValue;
    if (glob === undefined) {
      index += 1;
      glob = args[index] ?? "";
    }
    if (option.startsWith("--exclude")) skipped.push(glob);
    else if (option !== "--include" && glob.startsWith("!")) skipped.push(glob.slice(1));
    else {
      wanted.push(glob);
      // The last matching glob of rg wins, so a file that an earlier `!glob` left out can come back.
      if (option !== "--include") skipped = [];
    }
  }
  return { wanted, skipped };
}

export function searchedNames({ wanted, skipped, includesHidden = true }: NameOptions): SearchedNames {
  const wantedNames = wanted.map(plainNameMatcher);
  const skippedNames = skipped.map((glob) => plainNameMatcher(glob.replace(/^(?:\*\*\/)+/u, "").replace(/(?:\/\*\*)?\/?$/u, "")));
  const isWanted = (name: string) => wantedNames.some((matches) => matches === undefined || matches(name));
  const folder = (relativePath: string) => {
    const parts = relativePath.split("/");
    if (skippedNames.some((matches) => matches !== undefined && parts.some(matches))) return false;
    // A name that a glob of rg asks for is searched even when it is hidden.
    return includesHidden || parts.every((part) => !part.startsWith(".") || isWanted(part));
  };
  return { folder, file: (relativePath) => folder(relativePath) && (wantedNames.length === 0 || isWanted(basename(relativePath))) };
}

const MAX_GLOB_CHOICES = 64;

function plainNameMatcher(glob: string): ((name: string) => boolean) | undefined {
  const choices = braceChoices(glob, MAX_GLOB_CHOICES);
  if (!choices || choices.length === 0 || choices.some((choice) => /[[\]{}\\/]/u.test(choice))) return undefined;
  const regexes = choices.map((choice) => new RegExp(`^${[...choice].map((character) => {
    if (character === "*") return ".*";
    return character === "?" ? "." : character.replace(/[.+^$()|]/u, String.raw`\$&`);
  }).join("")}$`, "iu"));
  return (name) => regexes.some((regex) => regex.test(name));
}

const MAX_JUDGED_ENTRIES = 2_000;

export async function namingOfContents(folder: string, named: string): Promise<FolderContents> {
  const { entries, complete } = await walkTree(folder, { left: MAX_JUDGED_ENTRIES }, { excludes: [".git", ".terraform", "node_modules"] });
  const files = entries.filter(({ kind }) => kind !== "folder")
    .map(({ relative: path }) => ({ file: `${stripTrailingSlashes(named)}/${path}`, naming: secretNaming(`${named}/${path}`, true) }));
  const found = files.find(({ naming }) => naming === "secret") ?? files.find(({ naming }) => naming === "doubt");
  if (found) return found;
  return complete ? {} : { naming: "doubt" };
}

export function isHiddenBelow(root: string, path: string): boolean {
  return relative(root, path)
    .split(/[\\/]+/u)
    .some((segment) => segment.startsWith(".") && segment !== "." && segment !== "..");
}

export interface ProtectedRuleUnderRoot {
  readonly rule: SourcedGuardMePathRule;
  readonly base: string;
}

export function protectedRuleUnderRoot(
  policy: MergedGuardMePolicyConfig,
  root: string,
  includesHidden: boolean,
  homeDir = homedir(),
  reads?: SearchedNames,
): ProtectedRuleUnderRoot | undefined {
  const denyReads = policy.denyPaths.filter((rule) => rule.actions?.includes("read") ?? true);
  for (const rule of [...policy.zeroAccessPaths, ...policy.protectedCredentialPaths, ...denyReads]) {
    const base = anchoredRuleBase(rule.pattern, homeDir);
    if (base === undefined || base === root || !isPathInside(root, base)) {
      continue;
    }
    if (!includesHidden && isHiddenBelow(root, base)) {
      continue;
    }
    const below = toPosixPath(relative(root, base));
    if (reads && !(GLOB_START.test(rule.pattern) ? reads.folder(below) : reads.file(below))) {
      continue;
    }
    return { rule, base };
  }
  return undefined;
}

export function ruleBase(pattern: string, projectRoot: string, homeDir = homedir()): string | undefined {
  const expanded = pattern === "~" || pattern.startsWith("~/") ? `${homeDir}${pattern.slice(1)}` : pattern.replace(/^\.\//u, "");
  const globIndex = expanded.search(GLOB_START);
  const literal = globIndex < 0 ? expanded : expanded.slice(0, Math.max(expanded.lastIndexOf("/", globIndex), 0));
  return literal === "" ? undefined : resolve(projectRoot, literal);
}

function anchoredRuleBase(pattern: string, homeDir: string): string | undefined {
  const expanded = pattern === "~" || pattern.startsWith("~/") ? `${homeDir}${pattern.slice(1)}` : pattern;
  if (!expanded.startsWith("/")) {
    return undefined;
  }
  const globIndex = expanded.search(GLOB_START);
  const literal = globIndex < 0 ? expanded : expanded.slice(0, globIndex);
  const base = literal.endsWith("/") ? literal.slice(0, -1) : literal.slice(0, Math.max(literal.lastIndexOf("/"), 1));
  const resolved = resolve(globIndex < 0 ? expanded : base || "/");
  return resolved === "/" ? undefined : resolved;
}

export const MAX_TREE_ENTRIES = 20_000;

export interface TreeBudget {
  left: number;
}

export interface TreeEntry {
  readonly path: string;
  readonly relative: string;
  readonly kind: "file" | "folder" | "link" | "other";
}

export interface TreeWalk {
  readonly entries: readonly TreeEntry[];
  readonly complete: boolean;
}

export interface TreeWalkOptions {
  readonly followsLinks?: boolean;
  readonly excludes?: readonly string[];
  readonly namePrefix?: string;
}

export class TreeCoverageError extends Error {}

function excludeMatcher(patterns: readonly string[], prefix: string): (relativePath: string, isFolder: boolean) => boolean {
  const rules = patterns.flatMap((pattern) => {
    const body = stripTrailingSlashes(pattern);
    if (body === "" || /[[\]{}!\\]|\*\*|^[+-] /u.test(body)) return [];
    const source = [...body.replace(/^\/+/u, "")].map(excludePatternCharacter).join("");
    return [{ foldersOnly: pattern.endsWith("/"), regex: new RegExp(body.startsWith("/") ? `^${source}$` : `(?:^|/)${source}$`, "u") }];
  });
  if (rules.length === 0) return () => false;
  return (relativePath, isFolder) => rules.some(({ foldersOnly, regex }) => (!foldersOnly || isFolder) && regex.test(`${prefix}${relativePath}`));
}

function excludePatternCharacter(character: string): string {
  if (character === "*") return "[^/]*";
  if (character === "?") return "[^/]";
  return character.replace(/[.+^$()|]/u, String.raw`\$&`);
}

function entryKind(entry: Pick<import("node:fs").Dirent, "isDirectory" | "isFile" | "isSymbolicLink">): TreeEntry["kind"] {
  if (entry.isDirectory()) return "folder";
  if (entry.isFile()) return "file";
  return entry.isSymbolicLink() ? "link" : "other";
}

export async function walkTree(root: string, budget: TreeBudget, options: TreeWalkOptions = {}): Promise<TreeWalk> {
  const entries: TreeEntry[] = [];
  const isExcluded = excludeMatcher(options.excludes ?? [], options.namePrefix ?? "");
  const visited = new Set([root]);
  const queue = [{ path: root, relative: "" }];
  // Array iteration also visits directories appended to the queue below.
  for (const current of queue) {
    let children;
    try {
      children = await readdir(current.path, { withFileTypes: true });
    } catch {
      return { entries, complete: false };
    }
    for (const child of children) {
      const relativePath = current.relative === "" ? child.name : `${current.relative}/${child.name}`;
      const kind = entryKind(child);
      if (isExcluded(relativePath, kind === "folder")) continue;
      if (budget.left <= 0) return { entries, complete: false };
      budget.left -= 1;
      const entry = await walkedEntry(join(current.path, child.name), relativePath, kind, options.followsLinks);
      entries.push(entry);
      queueFolder(entry, visited, queue);
    }
  }
  return { entries, complete: true };
}

async function walkedEntry(path: string, relative: string, kind: TreeEntry["kind"], followsLinks: boolean | undefined): Promise<TreeEntry> {
  const followed = kind === "link" && followsLinks ? await linkedEntry(path, relative) : undefined;
  return followed ?? { path, relative, kind };
}

function queueFolder(entry: TreeEntry, visited: Set<string>, queue: { path: string; relative: string }[]): void {
  if (entry.kind !== "folder" || visited.has(entry.path)) return;
  visited.add(entry.path);
  queue.push({ path: entry.path, relative: entry.relative });
}

async function linkedEntry(path: string, relativePath: string): Promise<TreeEntry | undefined> {
  try {
    const real = await realpath(path);
    const stats = await stat(real);
    return { path: real, relative: relativePath, kind: entryKind(stats) };
  } catch {
    return undefined;
  }
}

export async function isFolder(path: string): Promise<boolean> {
  try {
    return (await stat(path)).isDirectory();
  } catch {
    return false;
  }
}

export async function holdsFiles(folder: string): Promise<boolean> {
  try {
    const directory = await opendir(folder);
    const first = await directory.read();
    await directory.close();
    return first !== null;
  } catch {
    return false;
  }
}

export function reachedTarget(path: string, action: PolicyAction, projectRoot: string, exists: boolean, bulk = true): PathTarget {
  const inside = isPathInside(projectRoot, path);
  return {
    kind: "path", raw: inside ? toPosixPath(relative(projectRoot, path)) || "." : path, absolutePath: path, canonicalPath: path,
    exists, projectRoot, isInsideProject: inside, action, ...(bulk ? { bulk: true as const } : {}),
  };
}

export interface SettledPath {
  readonly canonical: string;
  readonly exists: boolean;
}

export function pathSettler(): (path: string) => Promise<SettledPath> {
  const known = new Map<string, Promise<SettledPath>>();
  const settle = (path: string): Promise<SettledPath> => {
    const cached = known.get(path);
    if (cached) return cached;
    const found = (async () => {
      const parent = dirname(path);
      if (parent === path) return { canonical: path, exists: true };
      const above = await settle(parent);
      if (!above.exists) return { canonical: join(above.canonical, basename(path)), exists: false };
      const leaf = join(above.canonical, basename(path));
      try {
        return { canonical: await realpath(leaf), exists: true };
      } catch {
        return { canonical: await readlink(leaf).then((target) => resolve(above.canonical, target), () => leaf), exists: false };
      }
    })();
    known.set(path, found);
    return found;
  };
  return (path) => settle(resolve(path));
}

async function matchedNames(pattern: string, baseDirectory: string): Promise<readonly string[]> {
  const choices = braceChoices(pattern, MAX_DESTINATIONS) ?? [];
  return (await Promise.all(choices.map((choice) => wildcardFiles(choice, baseDirectory, MAX_DESTINATIONS)))).flatMap((found) => found ?? []);
}

const MAX_DESTINATIONS = 64;

export async function copyDestinationRoots(plan: Extract<TreePlan, { kind: "copy" }>, source: PathTarget, baseDirectory: string, homeDir?: string, behind?: TreeExpansion["behind"]): Promise<readonly string[] | undefined> {
  if (/[$`]/u.test(plan.destination)) return undefined;
  const written = expandHome(plan.destination, homeDir);
  const names = /[*?[\]{}]/u.test(written) ? await matchedNames(written, baseDirectory) : [written];
  if (names.length === 0) return undefined;
  const typed = names.map((name) => resolve(baseDirectory, name));
  const roots: string[] = [];
  for (const destination of [...typed, ...(behind ? (await Promise.all(typed.map(behind))).flat() : [])]) {
    roots.push(...await copyRootsAt(plan, source.raw, destination));
  }
  return roots;
}

async function copyRootsAt(plan: Extract<TreePlan, { kind: "copy" }>, source: string, destination: string): Promise<readonly string[]> {
  const intoFolder = plan.mode === "directory" || (plan.mode === "auto" && (plan.destination.endsWith("/") || await isFolder(destination)));
  const slash = source.length > 1 && source.endsWith("/");
  if (plan.keepsPath) return [join(destination, source.replace(/^\/+/u, ""))];
  if (!intoFolder || /(?:^|\/)\.\.?\/*$/u.test(source) || (slash && plan.trailingSlash === "contents")) return [destination];
  const named = join(destination, basename(stripTrailingSlashes(source)));
  return slash && plan.trailingSlash === "either" ? [named, destination] : [named];
}

export interface TreeExpansion {
  readonly budget?: TreeBudget;
  readonly isFresh?: (root: string) => Promise<boolean>;
  readonly behind?: (root: string) => Promise<readonly string[]>;
}

export function freshRootFinder(settle: (path: string) => Promise<SettledPath>, isFresh: TreeExpansion["isFresh"]): (root: string, path: string) => Promise<string | undefined> {
  const empty = new Map<string, Promise<boolean>>();
  return async (root, path) => {
    if (isFresh === undefined) return undefined;
    const top = (await settle(root)).canonical;
    const whole = empty.get(root) ?? isFresh(root);
    empty.set(root, whole);
    if (await whole) return top;
    const inside = relative(top, path);
    const [first = ""] = inside.split(/[\\/]/u);
    const started = join(top, first);
    return first === "" || first === ".." || started === path || (await settle(started)).exists ? undefined : started;
  };
}

interface CopyTargetOptions {
  readonly homeDir?: string;
  readonly isFresh?: NonNullable<TreeExpansion["isFresh"]>;
  readonly behind?: NonNullable<TreeExpansion["behind"]>;
  readonly landings?: Map<string, string[]>;
}

export async function copiedTargets(
  plan: Extract<TreePlan, { kind: "copy" }>,
  source: PathTarget,
  entries: readonly TreeEntry[],
  baseDirectory: string,
  { homeDir, isFresh, behind, landings }: CopyTargetOptions = {},
): Promise<readonly PathTarget[]> {
  const roots = await copyDestinationRoots(plan, source, baseDirectory, homeDir, behind);
  if (roots === undefined) throw new TreeCoverageError(`GuardMe cannot tell where '${source.raw}' is copied to. Write the folder it goes to literally.`);
  const projectRoot = source.projectRoot ?? baseDirectory;
  const settle = pathSettler();
  const freshRootOf = freshRootFinder(settle, entries.some(({ relative: inside }) => inside !== "") ? isFresh : undefined);
  const targets: PathTarget[] = [];
  for (const root of roots) {
    for (const entry of entries) {
      if (entry.kind === "folder") continue;
      const { canonical, exists } = await settle(join(root, ...entry.relative.split("/")));
      landings?.set(entry.path, [...(landings.get(entry.path) ?? []), canonical]);
      targets.push(landedTarget(canonical, projectRoot, exists, await freshRootOf(root, canonical)));
    }
  }
  return targets;
}

export async function unseenLandings(plan: Extract<TreePlan, { kind: "copy" }>, source: PathTarget, baseDirectory: string, homeDir?: string, behind?: TreeExpansion["behind"]): Promise<readonly PathTarget[]> {
  const roots = await copyDestinationRoots(plan, source, baseDirectory, homeDir, behind) ?? [];
  const name = basename(stripTrailingSlashes(source.raw));
  const settle = pathSettler();
  const takesContents = name === "." || name === ".." || source.raw.endsWith("/");
  const landed = roots.flatMap((root) => {
    const isPiRoot = basename(root) === ".pi";
    if (!isPiRoot && takesContents) return [];
    const landingName = takesContents || name === ".pi" ? "guardme.yaml" : name;
    const place = isPiRoot ? join(root, landingName) : root;
    return basename(dirname(place)) === ".pi" ? [place, join(place, "index.ts")] : [place];
  });
  return Promise.all(landed.map(async (path) => {
    const { canonical, exists } = await settle(path);
    return landedTarget(canonical, source.projectRoot ?? baseDirectory, exists, undefined);
  }));
}

export function landedTarget(path: string, projectRoot: string, exists: boolean, freshRoot: string | undefined): PathTarget {
  const target: PathTarget = { ...reachedTarget(path, "write", projectRoot, exists), ...(exists ? {} : { byPlace: true }) };
  return freshRoot !== undefined && !exists && path !== freshRoot && isPathInside(freshRoot, path) ? { ...target, fresh: freshRoot } : target;
}

export function treeNamePrefix(plan: WalkedTreePlan, raw: string): string {
  const name = stripTrailingSlashes(raw);
  if (plan.kind === "copy") return plan.trailingSlash === "contents" && !raw.endsWith("/") ? `${basename(name)}/` : "";
  return `${name}/`;
}

export async function expandTreeAccess(plan: WalkedTreePlan, source: PathTarget, baseDirectory: string, homeDir?: string, { budget = { left: MAX_TREE_ENTRIES }, isFresh, behind }: TreeExpansion = {}): Promise<readonly PathTarget[]> {
  const root = source.canonicalPath;
  if (!source.exists || root === undefined) return [];
  if (!(await isFolder(root))) {
    return plan.kind === "copy" ? copiedTargets(plan, source, [{ path: root, relative: "", kind: "file" }], baseDirectory, { homeDir, behind }) : [];
  }
  if (plan.kind === "copy" && plan.wholeFolders === false) return [];
  const projectRoot = source.projectRoot ?? baseDirectory;
  const action = source.action ?? "read";
  const walk = await walkTree(root, budget, { followsLinks: plan.followsLinks === true, excludes: plan.excludes ?? [], namePrefix: treeNamePrefix(plan, source.raw) });
  if (!walk.complete) {
    throw new TreeCoverageError(`GuardMe cannot check '${source.raw}' file by file: it holds more than ${MAX_TREE_ENTRIES} files, or a folder in it cannot be read. Name the folders you need, or leave the large ones out.`);
  }
  const landings = new Map<string, string[]>();
  const landed = plan.kind === "copy" ? await copiedTargets(plan, source, walk.entries, baseDirectory, { homeDir, isFresh, behind, landings }) : [];
  const reached = walk.entries.filter(({ kind }) => action !== "read" || kind !== "link").map(({ path }): PathTarget => {
    const landsAt = action === "read" ? landings.get(path) : undefined;
    return { ...reachedTarget(path, action, projectRoot, true), ...(action === "read" ? { byPlace: true as const } : {}), ...(landsAt ? { landsAt } : {}) };
  });
  return [...reached, ...landed];
}
