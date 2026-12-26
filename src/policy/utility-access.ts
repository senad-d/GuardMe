import { posix } from "node:path";

import { dockerHostPaths } from "./docker-call.ts";
import { globToRegExp } from "./paths.ts";
import { stripTrailingSlashes } from "./text-utils.ts";

export type TreePlan =
  | {
    readonly kind: "copy";
    readonly destination: string;
    readonly mode: "auto" | "directory" | "literal";
    readonly followsLinks: boolean;
    readonly wholeFolders?: boolean;
    readonly keepsPath?: boolean;
    readonly trailingSlash?: "contents" | "either";
    readonly excludes?: readonly string[];
    readonly links?: "kept" | "made";
  }
  | { readonly kind: "archive"; readonly followsLinks?: boolean; readonly excludes?: readonly string[] }
  | { readonly kind: "mount" };

export type WalkedTreePlan = Exclude<TreePlan, { readonly kind: "mount" }>;

export interface UtilityAccess {
  readonly rawPath: string;
  readonly action: "read" | "write" | "delete" | "move" | "list";
  readonly tree?: TreePlan;
}

export interface CopyCall {
  readonly sources: readonly string[];
  readonly destination?: string;
  readonly mode: "auto" | "directory" | "literal";
  readonly recursive: boolean;
  readonly followsLinks: boolean;
  readonly keepsPath: boolean;
  readonly excludes: readonly string[];
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly links?: "kept" | "made";
  readonly hardLinks?: true;
  readonly linkedFolders?: readonly string[];
}

const RSYNC_READ_OPTIONS: ReadonlySet<string> = new Set(["--files-from", "--exclude-from", "--include-from", "--password-file", "--read-batch", "--compare-dest", "--copy-dest", "--link-dest"]);
const RSYNC_WRITE_OPTIONS: ReadonlySet<string> = new Set(["--log-file", "--backup-dir", "--write-batch", "--only-write-batch", "--temp-dir", "--partial-dir"]);
const RSYNC_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  "--exclude", "--include", "--filter", "--rsh", "--rsync-path", "--out-format", "--log-file-format", "--chmod", "--chown", "--usermap", "--groupmap",
  "--max-size", "--min-size", "--max-alloc", "--bwlimit", "--timeout", "--contimeout", "--port", "--address", "--sockopts", "--suffix", "--block-size",
  "--compress-level", "--compress-choice", "--checksum-choice", "--skip-compress", "--iconv", "--info", "--debug", "--max-delete", "--modify-window",
  "--stop-at", "--stop-after", "--protocol", "--checksum-seed", "--remote-option", "--outbuf", "--early-input",
  ...RSYNC_READ_OPTIONS, ...RSYNC_WRITE_OPTIONS,
]);
const RSYNC_VALUE_LETTERS: ReadonlySet<string> = new Set(["e", "f", "B", "T", "M"]);
const RSYNC_REMOTE = /^(?:rsync:\/\/|[^/:]+::?)/u;

interface UtilityOption {
  readonly name: string;
  readonly value?: string;
}

function splitUtilityArgs(args: readonly string[], longValues: ReadonlySet<string>, shortValues: ReadonlySet<string>, stopsAtSeparator = true) {
  const options: UtilityOption[] = [];
  const operands: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (stopsAtSeparator && word === "--") {
      operands.push(...args.slice(index + 1));
      break;
    }
    if (word.startsWith("--")) {
      index += pushLongOption(word, args[index + 1], longValues, options);
      continue;
    }
    if (!word.startsWith("-") || word === "-") {
      operands.push(word);
      continue;
    }
    index += readShortOptions(word, args[index + 1], shortValues, options);
  }
  return { options, operands };
}

function pushLongOption(word: string, next: string | undefined, values: ReadonlySet<string>, options: UtilityOption[]): number {
  const equals = word.indexOf("=");
  if (equals >= 0) {
    options.push({ name: word.slice(0, equals), value: word.slice(equals + 1) });
    return 0;
  }
  const consumes = values.has(word);
  options.push({ name: word, value: consumes ? next : undefined });
  return consumes ? 1 : 0;
}

function readShortOptions(word: string, next: string | undefined, values: ReadonlySet<string>, options: UtilityOption[]): number {
  for (let at = 1; at < word.length; at += 1) {
    const letter = word[at] ?? "";
    const name = `-${letter}`;
    if (!values.has(letter)) {
      options.push({ name });
      continue;
    }
    const attached = word.slice(at + 1);
    options.push({ name, value: attached || next });
    return attached ? 0 : 1;
  }
  return 0;
}

const RSYNC_FILTERS: ReadonlySet<string> = new Set(["--include", "--filter", "--files-from", "--exclude-from", "--include-from"]);
const RSYNC_OUTPUTS: ReadonlySet<string> = new Set([...RSYNC_WRITE_OPTIONS, "-T"]);

function optionValues(options: readonly UtilityOption[], names: ReadonlySet<string>): string[] {
  return options.flatMap(({ name, value }) => value !== undefined && names.has(name) ? [value] : []);
}

export function rsyncCall(args: readonly string[]): CopyCall {
  const { options, operands } = splitUtilityArgs(args, RSYNC_VALUE_OPTIONS, RSYNC_VALUE_LETTERS, false);
  const flags = new Set(options.map(({ name }) => name));
  const any = (...names: readonly string[]) => names.some((name) => flags.has(name));
  const recursive = any("--archive", "--recursive", "-a", "-r");
  const followsLinks = any("--copy-links", "--copy-dirlinks", "--copy-unsafe-links", "-L", "-k");
  const keepsLinks = any("--archive", "--links", "-a", "-l");
  const keepsPath = any("--relative", "-R");
  const filtered = any("--cvs-exclude", "-C", "-F", "-f") || optionValues(options, RSYNC_FILTERS).length > 0;
  const excludes = optionValues(options, new Set(["--exclude"]));
  const reads = optionValues(options, RSYNC_READ_OPTIONS);
  const writes = optionValues(options, RSYNC_OUTPUTS);
  const linkedFrom = optionValues(options, new Set(["--link-dest"]));
  const destination = operands.length > 1 ? operands.at(-1) : undefined;
  const local = destination !== undefined && !RSYNC_REMOTE.test(destination) ? destination : undefined;
  // rsync reads a relative --link-dest from the folder it copies to.
  const linkedFolders = local === undefined ? [] : linkedFrom.map((folder) => /^[/~]/u.test(folder) ? folder : posix.normalize(`${local}/${folder}`));
  return {
    sources: destination === undefined ? operands : operands.slice(0, -1),
    ...(local === undefined ? {} : { destination: local }),
    mode: "directory", recursive, followsLinks, keepsPath, excludes: filtered ? [] : excludes, reads, writes,
    ...(keepsLinks && !args.some((arg) => arg === "--copy-links" || /^-[A-Za-z]*L/u.test(arg)) ? { links: "kept" as const } : {}),
    ...(linkedFolders.length > 0 ? { linkedFolders } : {}),
  };
}

const TARGET_LONG_VALUES: ReadonlySet<string> = new Set(["--target-directory", "--suffix"]);
const TARGET_SHORT_VALUES: ReadonlySet<string> = new Set(["t", "S"]);

function targetOptions(args: readonly string[]) {
  const { options, operands } = splitUtilityArgs(args, TARGET_LONG_VALUES, TARGET_SHORT_VALUES);
  let target: string | undefined;
  for (const { name, value } of options) {
    if (name === "-t" || name === "--target-directory") target = value;
  }
  const flags = new Set(options.map(({ name }) => name));
  return { operands, target, any: (...names: readonly string[]) => names.some((name) => flags.has(name)) };
}

function destinationMode(forcedFolder: boolean, literal: boolean): CopyCall["mode"] {
  if (forcedFolder) return "directory";
  return literal ? "literal" : "auto";
}

export function copyCall(name: "cp" | "mv", args: readonly string[]): CopyCall {
  const { operands, target, any } = targetOptions(args);
  const copies = name === "cp";
  const recursive = !copies || any("--recursive", "--archive", "-r", "-R", "-a");
  // BSD cp follows every link with -r. GNU cp and BSD cp follow them with -L and, for the names of the call, with -H.
  const followsLinks = any("--dereference") || (copies && any("-r", "-L", "-H"));
  const keepsPath = any("--parents");
  const keepsLinks = !copies || any("--recursive", "--archive", "--no-dereference", "-r", "-R", "-a", "-P", "-d");
  const dereferences = copies && any("--dereference", "-L");
  const symbolic = copies && any("--symbolic-link", "-s");
  const hard = copies && any("--link", "-l");
  const destination = target ?? (operands.length > 1 ? operands.at(-1) : undefined);
  const sources = target === undefined && destination !== undefined ? operands.slice(0, -1) : operands;
  const mode = destinationMode(target !== undefined || sources.length > 1, any("--no-target-directory", "-T"));
  const preserved = keepsLinks && !dereferences ? "kept" as const : undefined;
  const links = symbolic ? "made" as const : preserved;
  return {
    sources, ...(destination === undefined ? {} : { destination }), mode, recursive, followsLinks, keepsPath, excludes: [], reads: [], writes: [],
    ...(links ? { links } : {}), ...(hard && !symbolic ? { hardLinks: true as const } : {}),
  };
}

export interface LinkCall {
  readonly symbolic: boolean;
  readonly relative: boolean;
  readonly force: boolean;
  readonly keepsLink: boolean;
  readonly names: readonly string[];
  readonly destination?: string;
  readonly mode: "auto" | "directory" | "literal";
}

export function linkCall(args: readonly string[]): LinkCall {
  const { operands, target: folder, any } = targetOptions(args);
  const symbolic = any("--symbolic", "-s");
  const relative = any("--relative", "-r");
  // BSD ln removes an empty folder in the way with -F, and treats a link to a directory as a file with -h, like GNU ln -n.
  const force = any("--force", "-f", "-F");
  const keepsLink = any("--no-dereference", "-n", "-h");
  const destination = folder ?? (operands.length > 1 ? operands.at(-1) : undefined);
  const names = folder === undefined && operands.length > 1 ? operands.slice(0, -1) : operands;
  const mode = destinationMode(folder !== undefined || names.length > 1, any("--no-target-directory", "-T"));
  return { symbolic, relative, force, keepsLink, names, ...(destination === undefined ? {} : { destination }), mode };
}

export function isNamedByValue(path: string): boolean {
  return /[$`]/u.test(path);
}

export function utilityEffects(name: string, args: readonly string[]): readonly UtilityAccess[] | undefined {
  return namedEffects(name, args)?.filter(({ rawPath }) => !isNamedByValue(rawPath));
}

function namedEffects(name: string, args: readonly string[]): readonly UtilityAccess[] | undefined {
  switch (name) {
    case "ln":
      return linkEffects(args);
    case "wget":
      return wgetEffects(args);
    case "unzip":
      return unzipEffects(args);
    case "git":
      return gitEffects(args);
    case "docker":
    case "docker-compose":
      return dockerHostPaths(name === "docker" ? args : ["compose", ...args]).map((path) => path.action === "list" ? path : { ...path, tree: { kind: "mount" as const } });
    case "pi":
      return args.filter((arg) => arg.startsWith("@") && arg.length > 1).map((arg) => ({ rawPath: arg.slice(1), action: "read" as const }));
    case "sort":
      return optionFiles(args, new Map([["-o", "write"], ["--output", "write"]]), new Set(["-k", "-t", "-S", "-T", "--key", "--field-separator", "--buffer-size", "--temporary-directory", "--parallel", "--batch-size", "--compress-program", "--files0-from", "--random-source", "--sort"]));
    case "uniq":
      return uniqEffects(args);
    default:
      return undefined;
  }
}

const write = (rawPath: string): UtilityAccess => ({ rawPath, action: "write" });

function operands(args: readonly string[], valueOptions: ReadonlySet<string>): readonly string[] {
  const found: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word === "--") return [...found, ...args.slice(index + 1)];
    if (!word.startsWith("-") || word === "-") found.push(word);
    else if (valueOptions.has(word)) index += 1;
  }
  return found;
}

function optionFiles(args: readonly string[], options: ReadonlyMap<string, UtilityAccess["action"]>, valueOptions: ReadonlySet<string> = new Set()): readonly UtilityAccess[] {
  const found: UtilityAccess[] = [];
  const add = (action: UtilityAccess["action"] | undefined, value: string | undefined) => {
    if (action && value && value !== "-") found.push({ rawPath: value, action });
  };
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word === "--") break;
    if (word.startsWith("--")) {
      const equals = word.indexOf("=");
      const name = equals < 0 ? word : word.slice(0, equals);
      if (equals >= 0) add(options.get(name), word.slice(equals + 1));
      else if (options.has(name) || valueOptions.has(name)) {
        add(options.get(name), args[index + 1]);
        index += 1;
      }
      continue;
    }
    if (!word.startsWith("-") || word === "-") continue;
    index += addShortFileOption(word, args[index + 1], options, valueOptions, add);
  }
  return found;
}

function addShortFileOption(word: string, next: string | undefined, options: ReadonlyMap<string, UtilityAccess["action"]>, values: ReadonlySet<string>, add: (action: UtilityAccess["action"] | undefined, path: string | undefined) => void): number {
  for (let at = 1; at < word.length; at += 1) {
    const option = `-${word[at]}`;
    if (!options.has(option) && !values.has(option)) continue;
    const attached = word.slice(at + 1);
    add(options.get(option), attached || next);
    return attached ? 0 : 1;
  }
  return 0;
}

const LN_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-S", "--suffix", "-t", "--target-directory"]);

function linkEffects(args: readonly string[]): readonly UtilityAccess[] {
  const call = linkCall(args);
  const second = call.symbolic ? [] : call.names.map(write);
  const folders = optionFiles(args, new Map([["-t", "write"], ["--target-directory", "write"]]), new Set(["-S", "--suffix"]));
  const names = operands(args, LN_VALUE_OPTIONS);
  // A link in `.pi` decides what Pi reads there, and a link named `.pi` decides which `.pi/guardme.yaml` it reads.
  const created = (folder: string, sources: readonly string[]) => posix.basename(folder) !== ".pi" ? []
    : [...sources.map((source) => write(`${stripTrailingSlashes(folder)}/${posix.basename(source)}`)), ...(folder.endsWith("/") ? [] : [write(`${folder}/guardme.yaml`)])];
  if (folders.length > 0 || names.length === 0) return [...folders, ...folders.flatMap(({ rawPath }) => created(rawPath, names)), ...second];
  if (names.length === 1) {
    const source = stripTrailingSlashes(names[0]!);
    return [write(source.slice(source.lastIndexOf("/") + 1) || "."), ...second];
  }
  const destination = names.at(-1) ?? "";
  return [write(destination), ...created(destination, names.slice(0, -1)), ...second];
}

const WGET_FILES: ReadonlyMap<string, UtilityAccess["action"]> = new Map([
  ["-O", "write"], ["--output-document", "write"], ["-P", "write"], ["--directory-prefix", "write"], ["-o", "write"], ["--output-file", "write"],
  ["-a", "write"], ["--append-output", "write"], ["--save-cookies", "write"], ["--warc-file", "write"],
  ["-i", "read"], ["--input-file", "read"], ["--post-file", "read"], ["--body-file", "read"], ["--load-cookies", "read"], ["--config", "read"],
  ["--ca-certificate", "read"], ["--certificate", "read"], ["--private-key", "read"],
]);

function wgetEffects(args: readonly string[]): readonly UtilityAccess[] {
  return optionFiles(args, WGET_FILES, new Set(["-t", "--tries", "-T", "--timeout", "-U", "--user-agent", "--header", "-e", "--execute", "-l", "--level", "-A", "-R", "-D", "-w", "--wait", "-Q", "--quota", "-B", "--base", "--user", "--password", "--post-data", "--body-data", "--method", "--referer"]));
}

function unzipEffects(args: readonly string[]): readonly UtilityAccess[] {
  return optionFiles(args, new Map([["-d", "write"]]), new Set(["-x", "-P"]));
}

const UNIQ_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-f", "-s", "-w", "--skip-fields", "--skip-chars", "--check-chars"]);

function uniqEffects(args: readonly string[]): readonly UtilityAccess[] {
  const [, output] = operands(args, UNIQ_VALUE_OPTIONS);
  return output && output !== "-" ? [write(output)] : [];
}

export const GIT_GLOBAL_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env", "--attr-source"]);
const GIT_CHECKOUT_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-b", "-B", "--orphan", "--conflict", "--pathspec-from-file", "-U", "--unified", "--inter-hunk-context"]);
const GIT_RESTORE_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-s", "--source", "--conflict", "--pathspec-from-file", "-U", "--unified", "--inter-hunk-context"]);

const PATHSPEC_MAGIC = /^:(?:\(([^)]*)\)|([/!^]*))/u;
const PATHSPEC_PATTERN = /[*?[]/u;

function pathspecParts(name: string): readonly string[] | undefined {
  const [magic = "", words = "", signs = ""] = PATHSPEC_MAGIC.exec(name) ?? [];
  if (words.split(",").includes("exclude") || /[!^]/u.test(signs)) return undefined;
  return stripTrailingSlashes(name.slice(magic.length)).split("/")
    .map((part) => /^[.[]/u.test(part) && PATHSPEC_PATTERN.test(part) && globToRegExp(collapsePathspecClasses(part)).test(".pi") ? ".pi" : part);
}

function collapsePathspecClasses(part: string): string {
  const pieces: string[] = [];
  let cursor = 0;
  while (cursor < part.length) {
    const start = part.indexOf("[", cursor);
    if (start < 0) break;
    const end = part.indexOf("]", start + 1);
    if (end < 0) break;
    pieces.push(part.slice(cursor, start), "?");
    cursor = end + 1;
  }
  return pieces.join("") + part.slice(cursor);
}

function changedByGit(name: string): readonly UtilityAccess[] {
  const parts = pathspecParts(name);
  if (!parts) return [write(name)];
  const pattern = parts.findIndex((part) => PATHSPEC_PATTERN.test(part));
  const folder = pattern < 0 ? parts : parts.slice(0, pattern);
  if (/^\.{0,2}$/u.test(folder.at(-1) ?? "") || folder.at(-1) === ".pi") return [write(name), write(posix.join(name.startsWith("/") ? "/" : "", ...folder, "guardme.yaml"))];
  return pattern < 0 && folder.includes(".pi") ? [...new Set([name, folder.join("/")])].map(write) : [write(name)];
}

function gitEffects(args: readonly string[]): readonly UtilityAccess[] {
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    start += GIT_GLOBAL_VALUE_OPTIONS.has(args[start] ?? "") ? 2 : 1;
  }
  const [command = "", ...rest] = args.slice(start);
  const output = optionFiles(rest, new Map([["--output", "write"]]));
  switch (command) {
    case "mv":
      return operands(rest, new Set()).flatMap(changedByGit);
    case "rm":
      return rest.some((word) => word === "--cached" || word === "--dry-run" || /^-[a-z]*n/u.test(word)) ? []
        : operands(rest, new Set(["--pathspec-from-file"])).flatMap(changedByGit);
    case "checkout":
      return gitCheckoutEffects(rest);
    case "restore":
      return gitRestoreEffects(rest);
    case "archive":
      return [...output, ...optionFiles(rest, new Map([["-o", "write"]]))];
    case "format-patch":
      return optionFiles(rest, new Map([["-o", "write"], ["--output-directory", "write"]]));
    case "bundle": {
      const [action, file] = operands(rest, new Set());
      return action === "create" && file && file !== "-" ? [write(file)] : [];
    }
    default:
      return output;
  }
}

function gitCheckoutEffects(args: readonly string[]): readonly UtilityAccess[] {
  const separator = args.indexOf("--");
  if (separator >= 0) return args.slice(separator + 1).flatMap(changedByGit);
  const names = operands(args, GIT_CHECKOUT_VALUE_OPTIONS);
  const onlyPolicyPath = names.length === 1 && pathspecParts(names[0] ?? "")?.includes(".pi");
  return names.slice(onlyPolicyPath ? 0 : 1).flatMap(changedByGit);
}

function gitRestoreEffects(args: readonly string[]): readonly UtilityAccess[] {
  const staged = args.includes("--staged") || args.includes("-S");
  const worktree = args.includes("--worktree") || args.includes("-W");
  if (staged && !worktree) return [];
  return operands(args.filter((word) => !word.startsWith("--source=")), GIT_RESTORE_VALUE_OPTIONS).flatMap(changedByGit);
}
