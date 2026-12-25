import { opendir, readdir, readlink, realpath, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { basename, dirname, join, relative, resolve } from "node:path";

import type { MergedGuardMePolicyConfig, SourcedGuardMePathRule } from "../config/merge-policy.ts";
import type { PathTarget, PolicyAction } from "./action.ts";
import type { ExecutableCommandSegment } from "./commands.ts";
import { isGrepRecursiveFlag, splitGrepArgs } from "./grep-args.ts";
import { expandHome, isPathInside, toPosixPath } from "./paths.ts";
import { stripTrailingSlashes } from "./text-utils.ts";
import type { TreePlan } from "./utility-access.ts";

export interface RecursiveSearchRoot {
  readonly raw: string;
  readonly includesHidden: boolean;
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
    const includesHidden = !isRg || options.some((arg) => RG_HIDDEN_FLAGS.has(arg));
    const paths = operands.length === 0 ? ["."] : operands.filter((operand) => operand !== "-");
    for (const raw of paths) roots.push({ raw, includesHidden });
  }
  return roots;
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
    const source = [...body.replace(/^\/+/u, "")].map((character) => character === "*" ? "[^/]*" : character === "?" ? "[^/]" : character.replace(/[.+^$()|]/u, String.raw`\$&`)).join("");
    return [{ foldersOnly: pattern.endsWith("/"), regex: new RegExp(body.startsWith("/") ? `^${source}$` : `(?:^|/)${source}$`, "u") }];
  });
  if (rules.length === 0) return () => false;
  return (relativePath, isFolder) => rules.some(({ foldersOnly, regex }) => (!foldersOnly || isFolder) && regex.test(`${prefix}${relativePath}`));
}

export async function walkTree(root: string, budget: TreeBudget, options: TreeWalkOptions = {}): Promise<TreeWalk> {
  const entries: TreeEntry[] = [];
  const isExcluded = excludeMatcher(options.excludes ?? [], options.namePrefix ?? "");
  const visited = new Set([root]);
  const queue = [{ path: root, relative: "" }];
  for (let index = 0; index < queue.length; index += 1) {
    const current = queue[index] ?? { path: root, relative: "" };
    let children;
    try {
      children = await readdir(current.path, { withFileTypes: true });
    } catch {
      return { entries, complete: false };
    }
    for (const child of children) {
      const relativePath = current.relative === "" ? child.name : `${current.relative}/${child.name}`;
      const path = join(current.path, child.name);
      const kind = child.isDirectory() ? "folder" : child.isFile() ? "file" : child.isSymbolicLink() ? "link" : "other";
      if (isExcluded(relativePath, kind === "folder")) continue;
      if (budget.left <= 0) return { entries, complete: false };
      budget.left -= 1;
      const followed = kind === "link" && options.followsLinks ? await linkedEntry(path, relativePath) : undefined;
      const entry = followed ?? { path, relative: relativePath, kind };
      entries.push(entry);
      if (entry.kind === "folder" && !visited.has(entry.path)) {
        visited.add(entry.path);
        queue.push({ path: entry.path, relative: relativePath });
      }
    }
  }
  return { entries, complete: true };
}

async function linkedEntry(path: string, relativePath: string): Promise<TreeEntry | undefined> {
  try {
    const real = await realpath(path);
    const stats = await stat(real);
    return { path: real, relative: relativePath, kind: stats.isDirectory() ? "folder" : stats.isFile() ? "file" : "other" };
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

export async function copyDestinationRoots(plan: Extract<TreePlan, { kind: "copy" }>, source: PathTarget, baseDirectory: string, homeDir?: string, behind?: TreeExpansion["behind"]): Promise<readonly string[] | undefined> {
  if (/[$`*?[\]{}]/u.test(plan.destination)) return undefined;
  const typed = resolve(baseDirectory, expandHome(plan.destination, homeDir));
  const roots: string[] = [];
  for (const destination of [typed, ...(behind ? await behind(typed) : [])]) {
    const intoFolder = plan.mode === "directory" || (plan.mode === "auto" && (plan.destination.endsWith("/") || await isFolder(destination)));
    const named = join(destination, basename(stripTrailingSlashes(source.raw)));
    const slash = source.raw.length > 1 && source.raw.endsWith("/");
    if (plan.keepsPath) roots.push(join(destination, source.raw.replace(/^\/+/u, "")));
    else if (!intoFolder || /(?:^|\/)\.\.?\/*$/u.test(source.raw) || (slash && plan.trailingSlash === "contents")) roots.push(destination);
    else roots.push(named, ...(slash && plan.trailingSlash === "either" ? [destination] : []));
  }
  return roots;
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

export async function copiedTargets(
  plan: Extract<TreePlan, { kind: "copy" }>,
  source: PathTarget,
  entries: readonly TreeEntry[],
  baseDirectory: string,
  homeDir?: string,
  isFresh?: TreeExpansion["isFresh"],
  behind?: TreeExpansion["behind"],
  landings?: Map<string, string[]>,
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

export function landedTarget(path: string, projectRoot: string, exists: boolean, freshRoot: string | undefined): PathTarget {
  const target = reachedTarget(path, "write", projectRoot, exists);
  return freshRoot !== undefined && !exists && path !== freshRoot && isPathInside(freshRoot, path) ? { ...target, fresh: freshRoot } : target;
}

export function treeNamePrefix(plan: TreePlan, raw: string): string {
  const name = stripTrailingSlashes(raw);
  if (plan.kind === "copy") return plan.trailingSlash === "contents" && !raw.endsWith("/") ? `${basename(name)}/` : "";
  return `${name}/`;
}

export async function expandTreeAccess(plan: TreePlan, source: PathTarget, baseDirectory: string, homeDir?: string, { budget = { left: MAX_TREE_ENTRIES }, isFresh, behind }: TreeExpansion = {}): Promise<readonly PathTarget[]> {
  const root = source.canonicalPath;
  if (!source.exists || root === undefined) return [];
  if (!(await isFolder(root))) {
    return plan.kind === "copy" ? copiedTargets(plan, source, [{ path: root, relative: "", kind: "file" }], baseDirectory, homeDir, undefined, behind) : [];
  }
  if (plan.kind === "copy" && plan.wholeFolders === false) return [];
  const projectRoot = source.projectRoot ?? baseDirectory;
  const action = source.action ?? "read";
  const walk = await walkTree(root, budget, { followsLinks: plan.followsLinks === true, excludes: plan.excludes ?? [], namePrefix: treeNamePrefix(plan, source.raw) });
  if (!walk.complete) {
    throw new TreeCoverageError(`GuardMe cannot check '${source.raw}' file by file: it holds more than ${MAX_TREE_ENTRIES} files, or a folder in it cannot be read. Name the folders you need, or leave the large ones out.`);
  }
  const landings = new Map<string, string[]>();
  const landed = plan.kind === "copy" ? await copiedTargets(plan, source, walk.entries, baseDirectory, homeDir, isFresh, behind, landings) : [];
  const reached = walk.entries.filter(({ kind }) => action !== "read" || kind !== "link").map(({ path }): PathTarget => {
    const landsAt = action === "read" ? landings.get(path) : undefined;
    return { ...reachedTarget(path, action, projectRoot, true), ...(landsAt ? { landsAt } : {}) };
  });
  return [...reached, ...landed];
}
