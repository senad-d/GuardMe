import { posix } from "node:path";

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
  | { readonly kind: "archive"; readonly followsLinks?: boolean; readonly excludes?: readonly string[] };

export interface UtilityAccess {
  readonly rawPath: string;
  readonly action: "read" | "write" | "delete" | "move";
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

export function rsyncCall(args: readonly string[]): CopyCall {
  const operands: string[] = [];
  const excludes: string[] = [];
  const reads: string[] = [];
  const writes: string[] = [];
  let recursive = false;
  let followsLinks = false;
  let filtered = false;
  let keepsPath = false;
  let keepsLinks = false;
  const linkedFrom: string[] = [];
  const take = (option: string, value: string | undefined) => {
    if (value === undefined) return;
    if (option === "--link-dest") linkedFrom.push(value);
    if (option === "--exclude") excludes.push(value);
    else if (option === "--include" || option === "--filter" || option === "--files-from" || option === "--exclude-from" || option === "--include-from") filtered = true;
    if (RSYNC_READ_OPTIONS.has(option)) reads.push(value);
    else if (RSYNC_WRITE_OPTIONS.has(option)) writes.push(value);
  };
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word.startsWith("--")) {
      const equals = word.indexOf("=");
      const option = equals < 0 ? word : word.slice(0, equals);
      if (option === "--archive" || option === "--recursive") recursive = true;
      if (option === "--archive" || option === "--links") keepsLinks = true;
      else if (option === "--copy-links" || option === "--copy-dirlinks" || option === "--copy-unsafe-links") followsLinks = true;
      else if (option === "--cvs-exclude") filtered = true;
      else if (option === "--relative") keepsPath = true;
      if (equals >= 0) take(option, word.slice(equals + 1));
      else if (RSYNC_VALUE_OPTIONS.has(option)) take(option, args[++index]);
    } else if (word.startsWith("-") && word.length > 1) {
      for (let at = 1; at < word.length; at += 1) {
        const letter = word[at] ?? "";
        if (letter === "a" || letter === "r") recursive = true;
        else if (letter === "L" || letter === "k") followsLinks = true;
        if (letter === "a" || letter === "l") keepsLinks = true;
        else if (letter === "C" || letter === "F") filtered = true;
        else if (letter === "R") keepsPath = true;
        if (!RSYNC_VALUE_LETTERS.has(letter)) continue;
        const value = word.slice(at + 1) || args[++index];
        if (letter === "f") filtered = true;
        else if (letter === "T" && value !== undefined) writes.push(value);
        break;
      }
    } else {
      operands.push(word);
    }
  }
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

export function copyCall(name: "cp" | "mv", args: readonly string[]): CopyCall {
  const operands: string[] = [];
  let recursive = name === "mv";
  let followsLinks = false;
  let literal = false;
  let keepsPath = false;
  let target: string | undefined;
  let keepsLinks = name === "mv";
  let dereferences = false;
  let symbolic = false;
  let hard = false;
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word === "--") {
      operands.push(...args.slice(index + 1));
      break;
    }
    if (word.startsWith("--")) {
      const equals = word.indexOf("=");
      const option = equals < 0 ? word : word.slice(0, equals);
      if (name === "cp" && (option === "--recursive" || option === "--archive" || option === "--no-dereference")) keepsLinks = true;
      if (name === "cp" && option === "--dereference") dereferences = true;
      if (name === "cp" && option === "--symbolic-link") symbolic = true;
      if (name === "cp" && option === "--link") hard = true;
      if (option === "--recursive" || option === "--archive") recursive = true;
      else if (option === "--dereference") followsLinks = true;
      else if (option === "--no-target-directory") literal = true;
      else if (option === "--parents") keepsPath = true;
      if (option === "--target-directory") target = equals < 0 ? args[++index] : word.slice(equals + 1);
      else if (option === "--suffix" && equals < 0) index += 1;
    } else if (word.startsWith("-") && word.length > 1) {
      for (let at = 1; at < word.length; at += 1) {
        const letter = word[at] ?? "";
        if (name === "cp" && (letter === "r" || letter === "R" || letter === "a")) recursive = true;
        // BSD cp follows every link with -r. GNU cp and BSD cp follow them with -L and, for the names of the call, with -H.
        if (name === "cp" && (letter === "r" || letter === "L" || letter === "H")) followsLinks = true;
        if (name === "cp" && (letter === "r" || letter === "R" || letter === "a" || letter === "P" || letter === "d")) keepsLinks = true;
        if (name === "cp" && letter === "L") dereferences = true;
        if (name === "cp" && letter === "s") symbolic = true;
        if (name === "cp" && letter === "l") hard = true;
        if (letter === "T") literal = true;
        if (letter === "t" || letter === "S") {
          const value = word.slice(at + 1) || args[++index];
          if (letter === "t") target = value;
          break;
        }
      }
    } else {
      operands.push(word);
    }
  }
  const destination = target ?? (operands.length > 1 ? operands.at(-1) : undefined);
  const sources = target === undefined && destination !== undefined ? operands.slice(0, -1) : operands;
  const mode = target !== undefined || sources.length > 1 ? "directory" : literal ? "literal" : "auto";
  const links = symbolic ? "made" as const : keepsLinks && !dereferences ? "kept" as const : undefined;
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
  const operands: string[] = [];
  let symbolic = false;
  let relative = false;
  let force = false;
  let keepsLink = false;
  let literal = false;
  let folder: string | undefined;
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word === "--") {
      operands.push(...args.slice(index + 1));
      break;
    }
    if (word.startsWith("--")) {
      const equals = word.indexOf("=");
      const option = equals < 0 ? word : word.slice(0, equals);
      if (option === "--symbolic") symbolic = true;
      else if (option === "--relative") relative = true;
      else if (option === "--force") force = true;
      else if (option === "--no-dereference") keepsLink = true;
      else if (option === "--no-target-directory") literal = true;
      else if (option === "--target-directory") folder = equals < 0 ? args[++index] : word.slice(equals + 1);
      else if (option === "--suffix" && equals < 0) index += 1;
    } else if (word.startsWith("-") && word.length > 1) {
      for (let at = 1; at < word.length; at += 1) {
        const letter = word[at] ?? "";
        if (letter === "s") symbolic = true;
        else if (letter === "r") relative = true;
        // BSD ln removes an empty folder in the way with -F, and takes a link to a folder as a file with -h, as GNU ln does with -n.
        else if (letter === "f" || letter === "F") force = true;
        else if (letter === "n" || letter === "h") keepsLink = true;
        else if (letter === "T") literal = true;
        else if (letter === "t" || letter === "S") {
          const value = word.slice(at + 1) || args[++index];
          if (letter === "t") folder = value;
          break;
        }
      }
    } else {
      operands.push(word);
    }
  }
  const destination = folder ?? (operands.length > 1 ? operands.at(-1) : undefined);
  const names = folder === undefined && operands.length > 1 ? operands.slice(0, -1) : operands;
  const mode = folder !== undefined || names.length > 1 ? "directory" : literal ? "literal" : "auto";
  return { symbolic, relative, force, keepsLink, names, ...(destination === undefined ? {} : { destination }), mode };
}

export function utilityEffects(name: string, args: readonly string[]): readonly UtilityAccess[] | undefined {
  switch (name) {
    case "ln":
      return linkEffects(args);
    case "wget":
      return wgetEffects(args);
    case "unzip":
      return unzipEffects(args);
    case "git":
      return gitEffects(args);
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
    for (let at = 1; at < word.length; at += 1) {
      const option = `-${word[at]}`;
      if (!options.has(option) && !valueOptions.has(option)) continue;
      const attached = word.slice(at + 1);
      add(options.get(option), attached || args[index + 1]);
      if (!attached) index += 1;
      break;
    }
  }
  return found;
}

const LN_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-S", "--suffix", "-t", "--target-directory"]);

function linkEffects(args: readonly string[]): readonly UtilityAccess[] {
  const call = linkCall(args);
  const second = call.symbolic ? [] : call.names.map(write);
  const folders = optionFiles(args, new Map([["-t", "write"], ["--target-directory", "write"]]), new Set(["-S", "--suffix"]));
  const names = operands(args, LN_VALUE_OPTIONS);
  if (folders.length > 0 || names.length === 0) return [...folders, ...second];
  if (names.length === 1) {
    const source = stripTrailingSlashes(names[0]!);
    return [write(source.slice(source.lastIndexOf("/") + 1) || "."), ...second];
  }
  return [write(names.at(-1) ?? ""), ...second];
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
const GIT_CLONE_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  "-b", "--branch", "-o", "--origin", "--depth", "-c", "--config", "--reference", "--reference-if-able", "--separate-git-dir", "-j", "--jobs", "--filter",
  "--template", "-u", "--upload-pack", "--shallow-since", "--shallow-exclude", "--server-option", "--bundle-uri",
]);
const GIT_INIT_VALUE_OPTIONS: ReadonlySet<string> = new Set(["--template", "--separate-git-dir", "-b", "--initial-branch", "--object-format", "--ref-format"]);
const GIT_WORKTREE_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-b", "-B", "--reason", "--expire"]);

function gitEffects(args: readonly string[]): readonly UtilityAccess[] {
  return namedGitEffects(args).filter(({ rawPath }) => !/[$`]/u.test(rawPath));
}

function namedGitEffects(args: readonly string[]): readonly UtilityAccess[] {
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    start += GIT_GLOBAL_VALUE_OPTIONS.has(args[start] ?? "") ? 2 : 1;
  }
  const [command = "", ...rest] = args.slice(start);
  const output = optionFiles(rest, new Map([["--output", "write"]]));
  switch (command) {
    case "mv": {
      const names = operands(rest, new Set());
      const destination = names.at(-1);
      return names.length < 2 || !destination ? [] : [...names.slice(0, -1).map((rawPath) => ({ rawPath, action: "move" as const })), write(destination)];
    }
    case "rm":
      return rest.some((word) => word === "--cached" || word === "--dry-run" || /^-[a-z]*n/u.test(word)) ? []
        : operands(rest, new Set(["--pathspec-from-file"])).map((rawPath) => ({ rawPath, action: "delete" as const }));
    case "checkout": {
      const separator = rest.indexOf("--");
      if (separator >= 0) return rest.slice(separator + 1).map(write);
      return operands(rest, GIT_CHECKOUT_VALUE_OPTIONS).slice(1).map(write);
    }
    case "restore":
      return rest.some((word) => word === "--staged" || word === "-S") && !rest.some((word) => word === "--worktree" || word === "-W") ? []
        : operands(rest.filter((word) => !word.startsWith("--source=")), GIT_RESTORE_VALUE_OPTIONS).map(write);
    case "clone": {
      const [, folder] = operands(rest, GIT_CLONE_VALUE_OPTIONS);
      return folder ? [write(folder)] : [];
    }
    case "init": {
      const [folder] = operands(rest, GIT_INIT_VALUE_OPTIONS);
      return folder ? [write(folder)] : [];
    }
    case "worktree": {
      const [action, first, second] = operands(rest, GIT_WORKTREE_VALUE_OPTIONS);
      if (action === "add" && first) return [write(first)];
      if (action === "remove" && first) return [{ rawPath: first, action: "delete" }];
      return action === "move" && first && second ? [{ rawPath: first, action: "move" }, write(second)] : [];
    }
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
