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
  readonly unread: (path: string, use?: LinkUse) => Promise<MadeLink | undefined>;
}

interface LinkPlace {
  readonly link: string;
  readonly anyChild?: true;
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
  let state: "folder" | "absent" | "file" | "unknown" | "folder-or-gone" = entry === undefined ? "absent" : followed?.isDirectory() ? "folder" : "file";
  for (const change of earlier) {
    if (change === "removed") state = "absent";
    else if (change === "folder") state = "folder";
    else if (change === "unknown" && (state === "folder" || state === "folder-or-gone")) state = "folder-or-gone";
    else if (change === "unknown" || state !== "folder") state = "unknown";
  }
  if (state === "folder") return "inside";
  if (state === "folder-or-gone") return "inside-unless-removed";
  return state === "unknown" ? "either" : "itself";
}

export async function symbolicLinks(
  command: CommandWords,
  options: NormalizePolicyPathOptions,
  earlier: EarlierChanges,
  carriedSegmentId: number,
  assigned: (name: string, segment: ExecutableCommandSegment) => string = (name) => name,
): Promise<readonly MadeLink[]> {
  const drafts: { readonly link: string; readonly text: string; readonly from?: string; readonly madeBy: number; readonly doubt?: string; readonly needsTarget?: true }[] = [];
  const made: MadeLink[] = [];
  const read = async (words: CommandWords, carried: boolean) => {
    for (const segment of words.segments) {
      if (basename(segment.commandName ?? "") !== "ln") continue;
      const typed = linkCall(segment.argv.slice(1));
      if (!typed.symbolic) continue;
      const madeBy = carried ? carriedSegmentId : segment.segmentId;
      for (const folder of segmentFolders(words, segment.segmentId, options, true)) {
        const inFolder = (name: string) => name.replace(/\$\(\s*pwd\s*\)|`\s*pwd\s*`/gu, folder);
        const names = await linkNames(typed.names.map((name) => inFolder(carried ? name : assigned(name, segment))), folder, options.homeDir);
        const call: LinkCall = { ...typed, mode: typed.mode === "auto" && names.length > 1 ? "directory" : typed.mode };
        const spotOf = (destination: string) => linkSpot(destination, call, earlier(destination, madeBy));
        for (const { name, isRead } of names) {
          const text = expandHome(name, options.homeDir);
          const from = isAbsolute(text) ? "/" : call.relative ? folder : undefined;
          for (const { link, anyChild, doubt, needsTarget } of await linkPlaces(call, name, isRead, folder, options.homeDir, spotOf)) {
            const shared = { link, madeBy, ...(doubt === undefined ? {} : { doubt }), ...(needsTarget ? { needsTarget } : {}) };
            if (isRead && !anyChild) drafts.push({ ...shared, text, ...(from === undefined ? {} : { from }) });
            else if (!needsTarget) made.push({ ...shared, text: name, ...(anyChild ? { anyChild } : {}), ...(call.force ? { replaces: true as const } : {}) });
          }
        }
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

async function linkNames(names: readonly string[], folder: string, homeDir: string | undefined): Promise<readonly { readonly name: string; readonly isRead: boolean }[]> {
  const found: { name: string; isRead: boolean }[] = [];
  for (const name of names) {
    const choices = UNREAD_TEXT.test(name) ? undefined : PATTERN.test(name) ? braceChoices(name, MAX_NAMES) : [name];
    if (choices === undefined) {
      found.push({ name, isRead: false });
      continue;
    }
    for (const choice of choices) {
      const matches = /[*?[]/u.test(choice) ? await wildcardFiles(expandHome(choice, homeDir), folder, MAX_NAMES) : [choice];
      if (matches === undefined || matches.length === 0) found.push({ name: choice, isRead: false });
      else found.push(...matches.map((match) => ({ name: match, isRead: true })));
    }
  }
  return found;
}

async function linkPlaces(
  call: LinkCall,
  name: string,
  isRead: boolean,
  folder: string,
  homeDir: string | undefined,
  spotOf: (destination: string) => Promise<LinkSpot>,
): Promise<readonly LinkPlace[]> {
  const leaf = basename(stripTrailingSlashes(name));
  const leafIsRead = isRead || !(UNREAD_TEXT.test(leaf) || PATTERN.test(leaf));
  const named = leaf !== "" && leaf !== "." && leaf !== "..";
  const inside = (holder: string): readonly LinkPlace[] => leafIsRead ? (named ? [{ link: resolve(holder, leaf) }] : []) : [{ link: holder, anyChild: true }];
  const doubted = (places: readonly LinkPlace[], destination: string, spot: LinkSpot) => spot === "either" || spot === "inside-unless-removed"
    ? places.map((place) => ({ ...place, doubt: `GuardMe is not sure whether '${destination}' is the link or a folder that holds it when 'ln' runs. End the folder name with '/' in the ln command, or name the link in full.` }))
    : places;
  if (call.destination === undefined) {
    if (!leafIsRead) return [{ link: folder, anyChild: true }];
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
        if (made.place !== place || target === undefined || made.anyChild || (rest === "" && !enters(use, made.madeBy))) continue;
        const usedAsFolder = rest !== "" || use.asFolder === true;
        const leadsOn = known.some((other) => other !== made && isPathInside(other.link, target));
        if (doubt !== undefined && usedAsFolder && !leadsOn && !(await isFolder(target))) continue;
        if (made.needsTarget && !leadsOn && !(await isThere(target))) continue;
        found.push({ place: `${target}${rest}`, ...(doubt === undefined ? {} : { doubt }) });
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
        reached.push({ place, ...(doubt === undefined ? {} : { doubt }) });
        for (const found of await step(place, use)) {
          const handed = found.doubt ?? doubt;
          further.push({ place: found.place, ...(handed === undefined ? {} : { doubt: handed }) });
        }
      }
      next = further;
    }
    return reached;
  };

  const unread = async (path: string, use: LinkUse = {}): Promise<MadeLink | undefined> => {
    const known = (await placed).filter(({ target }) => target === undefined);
    if (known.length === 0) return undefined;
    for (const start of [resolve(path), ...(await places(path, use)).map(({ place }) => place)]) {
      for (let prefix = start, rest = ""; dirname(prefix) !== prefix; rest = `${sep}${basename(prefix)}${rest}`, prefix = dirname(prefix)) {
        const place = await placeOf(prefix);
        for (const made of known) {
          if (made.place !== place) continue;
          const [, child = ""] = rest.split(sep);
          const actsOnEntry = (made.anyChild ? rest === `${sep}${child}` : rest === "") && !enters(use, made.madeBy);
          const entry = made.anyChild ? await lstat(join(prefix, child)).catch(() => undefined) : undefined;
          const staysThere = entry !== undefined && (!made.replaces || entry.isDirectory());
          if (actsOnEntry || staysThere || (made.anyChild && rest === "")) continue;
          return made;
        }
      }
    }
    return undefined;
  };

  return { places, unread };
}

async function copiedLinkTargets({ source, roots, made }: LinkedCopy, path: string, onEntry: boolean): Promise<readonly string[]> {
  const found: string[] = [];
  for (const root of roots) {
    if (!isPathInside(root, path)) continue;
    const below = relative(root, path);
    const parts = below === "" ? [] : below.split(sep);
    if (made) {
      if (parts.length > 0 || !onEntry) found.push(join(source, ...parts));
      continue;
    }
    let current = source;
    for (let depth = 0; depth <= parts.length; depth += 1) {
      const entry = await lstat(current).catch(() => undefined);
      if (entry === undefined) {
        if (depth === 0 && (parts.length > 0 || !onEntry)) found.push(join(source, ...parts));
        break;
      }
      if (entry.isSymbolicLink()) {
        const text = depth === parts.length && onEntry ? undefined : await readlink(current).catch(() => undefined);
        if (text !== undefined) found.push(join(resolve(dirname(join(root, ...parts.slice(0, depth))), text), ...parts.slice(depth)));
        break;
      }
      if (!entry.isDirectory() || depth === parts.length) break;
      current = join(current, parts[depth] ?? "");
    }
  }
  return found;
}
