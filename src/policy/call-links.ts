import { lstat, readlink, stat } from "node:fs/promises";
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import type { MadeLink } from "./action.ts";
import { carriedCommandTexts, extractCommandWords, type CommandWords, type ExecutableCommandSegment } from "./commands.ts";
import { expandHome, isPathInside, type NormalizePolicyPathOptions } from "./paths.ts";
import { pathSettler } from "./recursive-search.ts";
import { braceChoices, wildcardFiles } from "./shell-patterns.ts";
import { segmentFolders } from "./shell-target-facts.ts";
import { stripTrailingSlashes } from "./text-utils.ts";
import { linkCall, type LinkCall } from "./utility-access.ts";

export type LinkSpot = "itself" | "inside" | "either" | "inside-unless-removed";
export type EarlierChange = "removed" | "folder" | "written" | "unknown";
export type EarlierChanges = (path: string, segmentId: number) => readonly EarlierChange[] | undefined;

export interface LinkedCopy {
  readonly source: string;
  readonly roots: readonly string[];
  readonly made: boolean;
  readonly madeBy: number;
}

export interface LinkUse {
  readonly users?: readonly number[];
  readonly asFolder?: boolean;
}

export interface PlaceBehindLink {
  readonly place: string;
  readonly doubt?: string;
}

export interface LinkFollower {
  readonly places: (path: string, use?: LinkUse) => Promise<readonly PlaceBehindLink[]>;
}

interface LinkPlace {
  readonly link: string;
  readonly doubt?: string;
  readonly needsTarget?: true;
}

const UNREAD_TEXT = /[$`]|^~[^/]/u;
const PATTERN = /[*?[\]{}]/u;
const MAX_HOPS = 8;
const MAX_PLACES = 16;
const MAX_NAMES = 64;

export async function linkSpot(destination: string, call: LinkCall, earlier: readonly EarlierChange[] | undefined): Promise<LinkSpot> {
  if (earlier === undefined) return "either";
  const entry = await lstat(destination).catch(() => undefined);
  const followed = entry?.isSymbolicLink() && !call.keepsLink ? await stat(destination).catch(() => undefined) : entry;
  const existing = followed?.isDirectory() ? "folder" : "file";
  const state = earlier.reduce<SpotState>((before, change) => changedSpot(before, change), entry === undefined ? "absent" : existing);
  if (state === "folder") return "inside";
  if (state === "folder-or-gone") return "inside-unless-removed";
  return state === "unknown" ? "either" : "itself";
}

type SpotState = "folder" | "absent" | "file" | "unknown" | "folder-or-gone";

function changedSpot(state: SpotState, change: EarlierChange): SpotState {
  if (change === "removed") return "absent";
  if (change === "folder") return "folder";
  if (change === "unknown" && (state === "folder" || state === "folder-or-gone")) return "folder-or-gone";
  return change === "unknown" || state !== "folder" ? "unknown" : state;
}

interface LinkDraft extends LinkPlace {
  readonly text: string;
  readonly from?: string;
  readonly madeBy: number;
}

export async function symbolicLinks(
  command: CommandWords,
  options: NormalizePolicyPathOptions,
  earlier: EarlierChanges,
  carriedSegmentId: number,
  assigned: (name: string, segment: ExecutableCommandSegment) => string = (name) => name,
): Promise<readonly MadeLink[]> {
  const drafts: LinkDraft[] = [];
  const made: MadeLink[] = [];
  const read = async (words: CommandWords, carried: boolean) => {
    for (const segment of words.segments) {
      if (basename(segment.commandName ?? "") !== "ln") continue;
      const typed = linkCall(segment.argv.slice(1));
      if (!typed.symbolic) continue;
      const madeBy = carried ? carriedSegmentId : segment.segmentId;
      for (const folder of segmentFolders(words, segment.segmentId, options, true)) {
        const names = typed.names.map((name) => carried ? name : assigned(name, segment));
        drafts.push(...await draftsInFolder(typed, names, folder, options.homeDir, madeBy, earlier));
      }
    }
  };
  await read(command, false);
  for (const carried of carriedCommandTexts(command.segments)) await read(extractCommandWords(carried), true);

  const targetOf = ({ link, text, from, madeBy, doubt, needsTarget }: (typeof drafts)[number], parent: string): MadeLink =>
    ({ link, target: resolve(from ?? parent, text), madeBy, ...(doubt === undefined ? {} : { doubt }), ...(needsTarget ? { needsTarget } : {}) });
  made.push(...drafts.map((draft) => targetOf(draft, dirname(draft.link))));
  const follow = linkFollower(made);
  for (const draft of drafts) {
    if (draft.from !== undefined) continue;
    for (const { place } of await follow.places(dirname(draft.link))) made.push(targetOf(draft, place));
  }
  return made.filter(({ link, target }) => link !== target);
}

async function draftsInFolder(
  typed: LinkCall, names: readonly string[], folder: string, homeDir: string | undefined, madeBy: number, earlier: EarlierChanges,
): Promise<readonly LinkDraft[]> {
  const inFolder = (name: string) => name.replace(/\$\(\s*pwd\s*\)|`\s*pwd\s*`/gu, folder);
  const expanded = await linkNames(names.map(inFolder), folder, homeDir);
  const call: LinkCall = { ...typed, mode: typed.mode === "auto" && expanded.length > 1 ? "directory" : typed.mode };
  const spotOf = (destination: string) => linkSpot(destination, call, earlier(destination, madeBy));
  const drafts: LinkDraft[] = [];
  for (const name of expanded) {
    const text = expandHome(name, homeDir);
    const relativeTo = call.relative ? folder : undefined;
    const from = isAbsolute(text) ? "/" : relativeTo;
    for (const place of await linkPlaces(call, name, folder, homeDir, spotOf)) {
      drafts.push({ ...place, madeBy, text, ...(from === undefined ? {} : { from }) });
    }
  }
  return drafts;
}

async function linkNames(names: readonly string[], folder: string, homeDir: string | undefined): Promise<readonly string[]> {
  const found: string[] = [];
  for (const name of names) {
    if (UNREAD_TEXT.test(name)) continue;
    const choices = PATTERN.test(name) ? braceChoices(name, MAX_NAMES) : [name];
    for (const choice of choices ?? []) {
      found.push(...(/[*?[]/u.test(choice) ? (await wildcardFiles(expandHome(choice, homeDir), folder, MAX_NAMES)) ?? [] : [choice]));
    }
  }
  return found;
}

async function linkPlaces(
  call: LinkCall,
  name: string,
  folder: string,
  homeDir: string | undefined,
  spotOf: (destination: string) => Promise<LinkSpot>,
): Promise<readonly LinkPlace[]> {
  const leaf = basename(stripTrailingSlashes(name));
  const named = leaf !== "" && leaf !== "." && leaf !== "..";
  const inside = (holder: string): readonly LinkPlace[] => named ? [{ link: resolve(holder, leaf) }] : [];
  const doubted = (places: readonly LinkPlace[], destination: string, spot: LinkSpot) => spot === "either" || spot === "inside-unless-removed"
    ? places.map((place) => ({ ...place, doubt: `GuardMe is not sure whether '${destination}' is the link or a folder that holds it when 'ln' runs. End the folder name with '/' in the ln command, or name the link in full.` }))
    : places;
  if (call.destination === undefined) {
    const spot = named ? await spotOf(resolve(folder, leaf)) : "inside";
    return spot === "inside" ? [] : doubted([{ link: resolve(folder, leaf), ...(spot === "inside-unless-removed" ? { needsTarget: true as const } : {}) }], leaf, spot);
  }
  if (UNREAD_TEXT.test(call.destination) || PATTERN.test(call.destination)) return [];
  const destination = resolve(folder, expandHome(call.destination, homeDir));
  if (call.mode === "directory" || call.destination.endsWith("/")) return inside(destination);
  const spot = await spotOf(destination);
  const itself: readonly LinkPlace[] = spot === "inside" ? [] : [{ link: destination, ...(spot === "inside-unless-removed" ? { needsTarget: true as const } : {}) }];
  return doubted(call.mode === "literal" || spot === "itself" ? itself : [...itself, ...inside(destination)], call.destination, spot);
}

export function linkFollower(links: readonly MadeLink[], copies: readonly LinkedCopy[] = []): LinkFollower {
  const settle = pathSettler();
  const placeOf = async (path: string) => join((await settle(dirname(path))).canonical, basename(path));
  const placed = Promise.all(links.map(async (made) => ({ ...made, place: await placeOf(made.link) })));
  const isFolder = (path: string) => stat(path).then((entry) => entry.isDirectory(), () => false);
  const isThere = (path: string) => lstat(path).then(() => true, () => false);
  const enters = (use: LinkUse, madeBy: number | undefined) => use.users === undefined || use.users.some((user) => user !== madeBy);

  const step = async (path: string, use: LinkUse): Promise<readonly PlaceBehindLink[]> => {
    const found: PlaceBehindLink[] = [];
    const known = await placed;
    for (let prefix = path, rest = ""; known.length > 0 && dirname(prefix) !== prefix; rest = `${sep}${basename(prefix)}${rest}`, prefix = dirname(prefix)) {
      const place = await placeOf(prefix);
      for (const made of known) {
        const { target, doubt } = made;
        if (made.place !== place || (rest === "" && !enters(use, made.madeBy))) continue;
        const usedAsFolder = rest !== "" || use.asFolder === true;
        if (!await canFollowLink(made, known, usedAsFolder, isFolder, isThere)) continue;
        found.push(withDoubt(`${target}${rest}`, doubt));
      }
    }
    for (const copy of copies) found.push(...(await copiedLinkTargets(copy, path, !enters(use, copy.madeBy))).map((place) => ({ place })));
    return found;
  };

  const places = async (path: string, use: LinkUse = {}): Promise<readonly PlaceBehindLink[]> => {
    const start = resolve(path);
    const seen = new Set([start]);
    const reached: PlaceBehindLink[] = [];
    let next = await step(start, use);
    for (let hop = 0; hop < MAX_HOPS && next.length > 0; hop += 1) {
      const further: PlaceBehindLink[] = [];
      for (const { place, doubt } of next.map((found) => ({ ...found, place: resolve(found.place) }))) {
        if (seen.has(place) || reached.length >= MAX_PLACES) continue;
        seen.add(place);
        reached.push(withDoubt(place, doubt));
        for (const found of await step(place, use)) further.push(withDoubt(found.place, found.doubt ?? doubt));
      }
      next = further;
    }
    return reached;
  };

  return { places };
}

function withDoubt(place: string, doubt: string | undefined): PlaceBehindLink {
  return doubt === undefined ? { place } : { place, doubt };
}

async function canFollowLink(made: MadeLink, known: readonly MadeLink[], usedAsFolder: boolean, isFolder: (path: string) => Promise<boolean>, isThere: (path: string) => Promise<boolean>): Promise<boolean> {
  if (known.some((other) => other !== made && isPathInside(other.link, made.target))) return true;
  if (made.doubt !== undefined && usedAsFolder && !await isFolder(made.target)) return false;
  return !made.needsTarget || await isThere(made.target);
}

async function copiedLinkTargets({ source, roots, made }: LinkedCopy, path: string, onEntry: boolean): Promise<readonly string[]> {
  const found: string[] = [];
  for (const root of roots) {
    if (!isPathInside(root, path)) continue;
    const below = relative(root, path);
    const parts = below === "" ? [] : below.split(sep);
    const namedSource = parts.length > 0 || !onEntry ? join(source, ...parts) : undefined;
    const target = made ? namedSource : await copiedLinkTarget(source, root, parts, onEntry, namedSource);
    if (target !== undefined) found.push(target);
  }
  return found;
}

async function copiedLinkTarget(source: string, root: string, parts: readonly string[], onEntry: boolean, namedSource: string | undefined): Promise<string | undefined> {
  let current = source;
  for (let depth = 0; depth <= parts.length; depth += 1) {
    const entry = await lstat(current).catch(() => undefined);
    if (entry === undefined) return depth === 0 ? namedSource : undefined;
    if (entry.isSymbolicLink()) {
      if (depth === parts.length && onEntry) return undefined;
      return resolveCopiedLink(current, root, parts, depth);
    }
    if (!entry.isDirectory() || depth === parts.length) break;
    current = join(current, parts[depth] ?? "");
  }
  return undefined;
}

async function resolveCopiedLink(current: string, root: string, parts: readonly string[], depth: number): Promise<string | undefined> {
  const text = await readlink(current).catch(() => undefined);
  if (text === undefined) return undefined;
  return join(resolve(dirname(join(root, ...parts.slice(0, depth))), text), ...parts.slice(depth));
}
