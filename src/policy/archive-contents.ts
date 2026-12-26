import { createReadStream } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import { posix } from "node:path";
import zlib from "node:zlib";

import { stripTrailingSlashes } from "./text-utils.ts";

export interface ArchiveMember {
  readonly name: string;
  readonly kind: "file" | "folder" | "link" | "hardlink" | "other";
  readonly target?: string;
}

export type ArchiveListing = { readonly members: readonly ArchiveMember[] } | { readonly unknown: string };

export interface ArchiveCall {
  readonly kind: "extract" | "create" | "list";
  readonly archive?: string;
  readonly folder?: string;
  readonly strip: number;
  readonly flat: boolean;
  readonly toStdout: boolean;
  readonly keepsNames: boolean;
  readonly picks: readonly string[];
  readonly patternPicks: boolean;
  readonly inputs: readonly string[];
  readonly recursive: boolean;
  readonly followsLinks: boolean;
  readonly moves: boolean;
  readonly excludes: readonly string[];
  readonly unknown?: string;
}

export const MAX_ARCHIVE_MEMBERS = 20_000;

const UNREAD_FORMAT = "GuardMe reads tar, gzip and zip archives only";
const GLOB = /[*?[]/u;
const TAR_NAMES: ReadonlySet<string> = new Set(["tar", "gtar", "bsdtar"]);
const SEVEN_ZIP_NAMES: ReadonlySet<string> = new Set(["7z", "7za", "7zr", "7zz"]);
const PYTHON = /^python(?:\d+(?:\.\d+)?)?$/u;

const BASE: ArchiveCall = {
  kind: "extract", strip: 0, flat: false, toStdout: false, keepsNames: false, picks: [], patternPicks: false,
  inputs: [], recursive: true, followsLinks: false, moves: false, excludes: [],
};

export function archiveCall(name: string, args: readonly string[]): ArchiveCall | undefined {
  const call = readCall(name, args);
  if (call?.archive === undefined || !/[$`]|^<\(/u.test(call.archive)) return call;
  const { archive: _computed, ...rest } = call;
  return rest;
}

function readCall(name: string, args: readonly string[]): ArchiveCall | undefined {
  if (name === "busybox" || name === "toybox") return args[0] === undefined || args[0] === name ? undefined : readCall(posix.basename(args[0]), args.slice(1));
  if (TAR_NAMES.has(name)) return tarCall(args);
  if (name === "unzip" || name === "zipinfo") return unzipCall(args, name === "zipinfo");
  if (name === "zip") return zipCall(args);
  if (SEVEN_ZIP_NAMES.has(name)) return sevenZipCall(args);
  if (PYTHON.test(name)) return pythonCall(args);
  if (name === "jar") return jarCall(args);
  if (name === "cpio") return cpioCall(args);
  if (name === "pax") return paxCall(args);
  if (name === "ditto") return dittoCall(args);
  if (name === "unrar") return unrarCall(args);
  if (name === "unar") return unarCall(args);
  return undefined;
}

const TAR_VALUE_LETTERS: ReadonlySet<string> = new Set(["f", "C", "b", "T", "X", "I", "K", "N", "F", "g", "V"]);
const TAR_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  "directory", "cd", "file", "strip-components", "strip", "exclude", "exclude-from", "files-from", "transform", "xform", "use-compress-program",
  "to-command", "owner", "group", "mode", "mtime", "newer", "newer-mtime", "after-date", "format", "blocking-factor", "record-size", "index-file",
  "info-script", "new-volume-script", "listed-incremental", "starting-file", "sort", "suffix", "tape-length", "volno-file", "warning",
  "xattrs-include", "xattrs-exclude", "pax-option", "add-file", "group-map", "owner-map", "label", "level", "rmt-command", "rsh-command",
  "include", "options", "passphrase", "older", "older-mtime", "newer-than", "older-than", "uid", "gid", "uname", "gname",
  "exclude-tag", "exclude-tag-all", "exclude-tag-under",
]);
const TAR_SUFFIX = /\.(?:tar(?:\.(?:gz|bz2|xz|zst|Z|lz|lzma|lzo))?|tgz|tbz2?|txz|tzst|taz|tlz)$/u;

function joined(folder: string, name: string): string {
  return folder === "" || name.startsWith("/") || name.startsWith("~") ? name : `${stripTrailingSlashes(folder)}/${name}`;
}

function tarCall(args: readonly string[]): ArchiveCall | undefined {
  let mode: ArchiveCall["kind"] | undefined;
  let archive: string | undefined;
  let archives = 0;
  let folder = "";
  let topLevel: string | true | undefined;
  let strip = 0;
  let toStdout = false;
  let keepsNames = false;
  let followsLinks = false;
  let patternPicks = false;
  let namesMembers = false;
  let plainExcludes = true;
  let unknown: string | undefined;
  const operands: string[] = [];
  const excludes: string[] = [];
  const note = (reason: string) => {
    unknown ??= reason;
  };
  const apply = (option: string, value: string | undefined) => {
    switch (option) {
      case "x": case "extract": case "get": mode = "extract"; break;
      case "c": case "create": case "r": case "append": case "u": case "update": case "A": case "catenate": case "concatenate": mode = "create"; break;
      case "delete": mode = "create"; namesMembers = true; break;
      case "t": case "list": case "d": case "diff": case "compare": mode ??= "list"; break;
      case "f": case "file": archive = value; archives += 1; break;
      case "C": case "directory": case "cd": folder = joined(folder, value ?? ""); break;
      case "strip-components": case "strip": strip = Number.parseInt(value ?? "0", 10) || 0; break;
      case "O": case "to-stdout": case "to-command": toStdout = true; break;
      case "P": case "absolute-names": keepsNames = true; break;
      case "h": case "L": case "H": case "dereference": followsLinks = true; break;
      // GNU tar applies --exclude to the names behind it only, and leaves a pattern with a `/` at its end to the version.
      case "exclude": if (value !== undefined && operands.length === 0 && !value.endsWith("/")) excludes.push(value); break;
      case "one-top-level": topLevel = value ?? true; break;
      case "wildcards": patternPicks = true; break;
      case "anchored": case "no-wildcards": plainExcludes = false; break;
      case "transform": case "xform": case "s": note("the call renames what it unpacks"); break;
      case "i": case "ignore-zeros": case "M": case "multi-volume": note("the archive can have more than one part"); break;
      case "T": case "files-from": case "I": note("the call takes its names from another file"); break;
      default: break;
    }
  };
  walkTarArgs(args, apply, (word) => operands.push(mode === "create" && !namesMembers ? joined(folder, word) : word));
  if (mode === undefined) return undefined;
  if (archives > 1) note("the archive can have more than one part");
  if (archive !== undefined && /^[^/]+:/u.test(archive)) note("the archive is on another machine");
  if (archive === "-") archive = undefined;
  folder = tarTopFolder(folder, topLevel, archive, note);
  const picks = mode === "extract" ? operands : [];
  return {
    ...BASE,
    kind: mode,
    ...(archive === undefined ? {} : { archive }),
    ...(folder === "" || mode === "create" ? {} : { folder }),
    strip, toStdout, keepsNames, followsLinks,
    picks,
    patternPicks: patternPicks || picks.some((pick) => GLOB.test(pick)),
    inputs: mode === "create" && !namesMembers ? operands : [],
    excludes: plainExcludes ? excludes : [],
    ...(unknown === undefined ? {} : { unknown }),
  };
}

function tarTopFolder(folder: string, topLevel: string | true | undefined, archive: string | undefined, note: (reason: string) => void): string {
  if (topLevel === undefined) return folder;
  if (topLevel !== true) return joined(folder, topLevel);
  const base = archive === undefined ? "" : posix.basename(archive).replace(TAR_SUFFIX, "");
  if (base !== "") return joined(folder, base);
  note("the folder it unpacks into is named after the archive");
  return folder;
}

type ApplyOption = (option: string, value: string | undefined) => void;

function tarOptionsStart(args: readonly string[], apply: ApplyOption): number {
  const [first = ""] = args;
  if (!/^[A-Za-z0-9]+$/u.test(first)) return 0;
  let next = 1;
  for (const letter of first) apply(letter, TAR_VALUE_LETTERS.has(letter) ? args[next++] : undefined);
  return next;
}

function walkTarArgs(args: readonly string[], apply: ApplyOption, operand: (word: string) => void): void {
  for (let index = tarOptionsStart(args, apply); index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word === "--") {
      args.slice(index + 1).forEach(operand);
      return;
    }
    if (word.startsWith("--")) {
      index += tarLongOption(word, args[index + 1], apply);
    } else if (word.startsWith("-") && word.length > 1) {
      index += archiveShortOptions(word, args[index + 1], TAR_VALUE_LETTERS, apply);
    } else operand(word);
  }
}

function tarLongOption(word: string, next: string | undefined, apply: ApplyOption): number {
  const equals = word.indexOf("=");
  if (equals >= 0) {
    apply(word.slice(2, equals), word.slice(equals + 1));
    return 0;
  }
  const option = word.slice(2);
  const takesValue = TAR_VALUE_OPTIONS.has(option);
  apply(option, takesValue ? next : undefined);
  return takesValue ? 1 : 0;
}

function archiveShortOptions(word: string, next: string | undefined, takesValue: ReadonlySet<string>, apply: ApplyOption): number {
  for (let at = 1; at < word.length; at += 1) {
    const letter = word[at] ?? "";
    if (!takesValue.has(letter)) {
      apply(letter, undefined);
      continue;
    }
    const attached = word.slice(at + 1);
    apply(letter, attached || next);
    return attached ? 0 : 1;
  }
  return 0;
}

function unzipCall(args: readonly string[], listsOnly: boolean): ArchiveCall | undefined {
  const { operands, flags, folder } = unzipOptions(args);
  const [archive, ...picks] = operands;
  if (archive === undefined) return undefined;
  const kind = listsOnly || /[lvtzZ]/u.test(flags) ? "list" : "extract";
  return { ...BASE, kind, archive, ...(folder === undefined ? {} : { folder }), flat: flags.includes("j"), toStdout: /[pc]/u.test(flags), keepsNames: flags.includes(":"), picks, patternPicks: picks.some((pick) => GLOB.test(pick)) };
}

function isArchiveOperand(word: string): boolean {
  return !word.startsWith("-") || word === "-";
}

function unzipOptions(args: readonly string[]) {
  let folder: string | undefined;
  let excluding = false;
  const flags: string[] = [];
  const operands: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (isArchiveOperand(word)) {
      if (!excluding) operands.push(word);
      continue;
    }
    if (word === "-x") {
      excluding = true;
      continue;
    }
    if (word.startsWith("-d")) {
      index += Number(word === "-d");
      folder = word.slice(2) || args[index];
      excluding = false;
      continue;
    }
    if (["-P", "-O", "-I"].includes(word)) index += 1;
    else flags.push(word.slice(1));
  }
  return { operands, flags: flags.join(""), folder };
}

const ZIP_VALUE_LETTERS: ReadonlySet<string> = new Set(["b", "t", "n", "P", "O", "s"]);

function zipCall(args: readonly string[]): ArchiveCall | undefined {
  let recursive = false;
  let followsLinks = true;
  let moves = false;
  let deletes = false;
  let listing = false;
  let unknown: string | undefined;
  let output: string | undefined;
  const operands: string[] = [];
  const apply: ApplyOption = (option, value) => {
    switch (option) {
      case "r": case "R": case "--recurse-paths": case "--recurse-patterns": recursive = true; break;
      case "y": case "--symlinks": followsLinks = false; break;
      case "m": case "--move": moves = true; break;
      case "d": case "--delete": deletes = true; break;
      case "O": case "--output-file": case "--out": output = value; break;
      default: break;
    }
  };
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    switch (word) {
      case "-@": unknown = "the call takes its names from another file"; break;
      case "-x": case "-i": case "--exclude": case "--include": listing = true; break;
      case "--output-file": case "--out": output = args[++index]; break;
      case "-tt": case "-TT": index += 1; break;
      case "-ll": break;
      default:
        if (word.startsWith("-") && word.length > 1) {
          listing = false;
          index += zipOption(word, args[index + 1], apply);
        } else if (!listing) operands.push(word);
    }
  }
  const [archive, ...inputs] = operands;
  if (archive === undefined) return undefined;
  const written = output ?? archive;
  return {
    ...BASE, kind: "create", ...(written === "-" ? {} : { archive: written }),
    inputs: deletes ? [] : [...(output === undefined ? [] : [archive]), ...inputs], recursive, followsLinks, moves,
    ...(unknown === undefined ? {} : { unknown }),
  };
}

function zipOption(word: string, next: string | undefined, apply: ApplyOption): number {
  if (!word.startsWith("--")) return archiveShortOptions(word, next, ZIP_VALUE_LETTERS, apply);
  apply(word, undefined);
  return 0;
}

function sevenZipCall(args: readonly string[]): ArchiveCall | undefined {
  const operands = args.filter((word) => !word.startsWith("-"));
  const [command = "", archive, ...inputs] = operands;
  const folder = args.find((word) => word.startsWith("-o") && word.length > 2)?.slice(2);
  if (command === "l" || command === "t") return { ...BASE, kind: "list", ...(archive === undefined ? {} : { archive }) };
  if (command === "a" || command === "u") return { ...BASE, kind: "create", ...(archive === undefined ? {} : { archive }), inputs, followsLinks: true };
  if (command !== "x" && command !== "e") return undefined;
  return {
    ...BASE, ...(archive === undefined ? {} : { archive }), ...(folder === undefined ? {} : { folder }), flat: command === "e",
    toStdout: args.includes("-so"), unknown: UNREAD_FORMAT,
  };
}

function pythonCall(args: readonly string[]): ArchiveCall | undefined {
  const at = args.indexOf("-m");
  const module = at < 0 ? undefined : args[at + 1];
  if ((module !== "zipfile" && module !== "tarfile") || args.slice(0, at).some((word) => !word.startsWith("-"))) return undefined;
  const [action = "", archive, ...rest] = args.slice(at + 2);
  if (action === "-l" || action === "--list" || action === "-t" || action === "--test") return { ...BASE, kind: "list", ...(archive === undefined ? {} : { archive }) };
  if (action === "-c" || action === "--create") return { ...BASE, kind: "create", ...(archive === undefined ? {} : { archive }), inputs: rest, followsLinks: true };
  if (action !== "-e" && action !== "--extract") return undefined;
  const folder = rest.find((word) => !word.startsWith("-"));
  return { ...BASE, ...(archive === undefined ? {} : { archive }), ...(folder === undefined ? {} : { folder }) };
}

function jarCall(args: readonly string[]): ArchiveCall | undefined {
  const [first = "", ...rest] = args;
  const letters = first.replace(/^-+/u, "");
  if (!/^[A-Za-z0]+$/u.test(letters)) return undefined;
  const values = [...letters].filter((letter) => "fme".includes(letter));
  const archive = letters.includes("f") ? rest[values.indexOf("f")] : undefined;
  const operands = rest.slice(values.length);
  if (letters.includes("t")) return { ...BASE, kind: "list", ...(archive === undefined ? {} : { archive }) };
  if (letters.includes("c") || letters.includes("u")) {
    return { ...BASE, kind: "create", ...(archive === undefined ? {} : { archive }), inputs: jarInputs(operands), followsLinks: true };
  }
  if (!letters.includes("x")) return undefined;
  return { ...BASE, ...(archive === undefined ? {} : { archive }), picks: operands, patternPicks: operands.some((pick) => GLOB.test(pick)) };
}

function optionValue(args: readonly string[], short: string, long: string): string | undefined {
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] ?? "";
    if (word === short || word === long) return args[index + 1];
    if (word.startsWith(`${long}=`)) return word.slice(long.length + 1);
  }
  return undefined;
}

function cpioCall(args: readonly string[]): ArchiveCall | undefined {
  const letters = args.filter((word) => /^-[A-Za-z]+$/u.test(word)).join("");
  const archive = optionValue(args, "-F", "--file") ?? optionValue(args, "-I", "--file");
  const folder = optionValue(args, "-D", "--directory");
  if (letters.includes("t") || args.includes("--list")) return { ...BASE, kind: "list", ...(archive === undefined ? {} : { archive }) };
  if (!letters.includes("i") && !args.includes("--extract")) return undefined;
  return { ...BASE, ...(archive === undefined ? {} : { archive }), ...(folder === undefined ? {} : { folder }), unknown: UNREAD_FORMAT };
}

function paxCall(args: readonly string[]): ArchiveCall | undefined {
  const letters = args.filter((word) => /^-[A-Za-z]+$/u.test(word)).join("");
  const archive = optionValue(args, "-f", "--file");
  if (!letters.includes("r")) return letters.includes("w") ? undefined : { ...BASE, kind: "list", ...(archive === undefined ? {} : { archive }) };
  return { ...BASE, ...(archive === undefined ? {} : { archive }), unknown: UNREAD_FORMAT };
}

function dittoCall(args: readonly string[]): ArchiveCall | undefined {
  if (!args.includes("-x")) return undefined;
  const operands = args.filter((word) => !word.startsWith("-"));
  const folder = operands.at(-1);
  const [archive] = operands;
  if (operands.length < 2 || folder === undefined) return undefined;
  return { ...BASE, ...(archive === undefined ? {} : { archive }), folder, unknown: UNREAD_FORMAT };
}

function unrarCall(args: readonly string[]): ArchiveCall | undefined {
  const [command = "", archive, ...rest] = args.filter((word) => !word.startsWith("-"));
  if (command !== "x" && command !== "e") return ["l", "v", "t", "lb", "vb"].includes(command) ? { ...BASE, kind: "list", ...(archive === undefined ? {} : { archive }) } : undefined;
  const folder = rest.at(-1)?.endsWith("/") ? rest.at(-1) : undefined;
  return { ...BASE, ...(archive === undefined ? {} : { archive }), ...(folder === undefined ? {} : { folder }), flat: command === "e", unknown: UNREAD_FORMAT };
}

function unarCall(args: readonly string[]): ArchiveCall | undefined {
  const folder = optionValue(args, "-o", "-output-directory");
  const archive = args.find((word, index) => !word.startsWith("-") && args[index - 1] !== "-o" && args[index - 1] !== "-output-directory");
  if (archive === undefined) return undefined;
  return { ...BASE, archive, ...(folder === undefined ? {} : { folder }), unknown: UNREAD_FORMAT };
}

function parts(name: string): readonly string[] {
  return name.split("/").filter((part) => part !== "" && part !== ".");
}

function isPicked(call: ArchiveCall, name: string): boolean {
  if (call.picks.length === 0 || call.patternPicks) return true;
  const clean = parts(name).join("/");
  return call.picks.some((pick) => {
    const wanted = parts(pick).join("/");
    return clean === wanted || clean.startsWith(`${wanted}/`);
  });
}

function landings(call: ArchiveCall, name: string, stripped: boolean): readonly string[] {
  const all = parts(name);
  const kept = stripped ? all.slice(call.strip) : all;
  if (kept.length === 0) return [];
  const absolute = name.startsWith("/");
  const climbs = kept.includes("..");
  const found: string[] = [];
  if (call.keepsNames) found.push(`${absolute ? "/" : ""}${kept.join("/")}`);
  if (!call.keepsNames || climbs) {
    // GNU tar drops a name up to its last `../`, unzip drops each `..` on its own, and both drop a leading `/`.
    found.push(kept.slice(kept.lastIndexOf("..") + 1).join("/"), kept.filter((part) => part !== "..").join("/"));
  }
  const names = call.flat ? found.map((path) => posix.basename(path)) : found;
  return [...new Set(names.filter((path) => path !== "" && path !== "/"))];
}

function behindLinks(path: string, links: ReadonlyMap<string, string>): readonly string[] {
  const found: string[] = [];
  let current = path;
  for (let depth = 0; depth < 8; depth += 1) {
    const holder = [...links.keys()].filter((link) => current.startsWith(`${link}/`)).sort((a, b) => b.length - a.length)[0];
    if (holder === undefined) break;
    const target = links.get(holder) ?? "";
    const rest = current.slice(holder.length);
    current = target.startsWith("/") ? posix.normalize(`${target}${rest}`) : posix.normalize(`${posix.dirname(holder)}/${target}${rest}`);
    found.push(current);
  }
  return found;
}

function jarInputs(operands: readonly string[]): readonly string[] {
  const inputs: string[] = [];
  for (let index = 0; index < operands.length; index += 1) {
    if (operands[index] === "-C") {
      inputs.push(joined(operands[index + 1] ?? "", operands[index + 2] ?? ""));
      index += 2;
    } else inputs.push(operands[index] ?? "");
  }
  return inputs;
}

export interface ExtractedPaths {
  readonly writes: readonly string[];
  readonly reads: readonly string[];
  readonly links: readonly { readonly path: string; readonly target: string }[];
}

export function extractedPaths(call: ArchiveCall, members: readonly ArchiveMember[]): ExtractedPaths {
  const writes = new Set<string>();
  const reads = new Set<string>();
  const links = new Map<string, string>();
  const touched = call.toStdout ? reads : writes;
  for (const member of members) {
    if (member.kind === "folder" || !isPicked(call, member.name)) continue;
    addMemberLandings(call, member, touched, links);
    if (member.kind === "hardlink" && member.target !== undefined && !call.toStdout) {
      for (const target of landings(call, member.target, false)) {
        writes.add(target);
        reads.add(target);
      }
    }
  }
  return { writes: [...writes], reads: [...reads], links: [...links].map(([path, target]) => ({ path, target })) };
}

function addMemberLandings(call: ArchiveCall, member: ArchiveMember, touched: Set<string>, links: Map<string, string>): void {
  for (const path of landings(call, member.name, true)) {
    touched.add(path);
    for (const behind of behindLinks(path, links)) touched.add(behind);
    if (member.kind === "link" && member.target !== undefined && !call.toStdout) links.set(path, member.target);
  }
}

const BLOCK = 512;
const MAX_HEADER_DATA = 1024 * 1024;
const MAX_STREAM_BYTES = 1024 * 1024 * 1024;
const MAX_READ_MS = 3000;

class Unreadable extends Error {}

interface ByteSource {
  read(length: number): Promise<Buffer | undefined>;
  skip(length: number): Promise<void>;
}

function fileSource(handle: FileHandle, size: number): ByteSource {
  let position = 0;
  return {
    async read(length) {
      if (position >= size) return undefined;
      if (position + length > size) throw new Unreadable("it ends in the middle of a file");
      const buffer = Buffer.alloc(length);
      const { bytesRead } = await handle.read(buffer, 0, length, position);
      if (bytesRead !== length) throw new Unreadable("it ends in the middle of a file");
      position += length;
      return buffer;
    },
    async skip(length) {
      position += length;
      if (position > size) throw new Unreadable("it ends in the middle of a file");
    },
  };
}

function streamSource(stream: AsyncIterable<Buffer>): ByteSource {
  const iterator = stream[Symbol.asyncIterator]();
  const started = performance.now();
  let pending: Buffer = Buffer.alloc(0);
  let taken = 0;
  let ended = false;
  const fill = async (length: number) => {
    const chunks = [pending];
    let have = pending.length;
    while (have < length && !ended) {
      if (taken > MAX_STREAM_BYTES || performance.now() - started > MAX_READ_MS) throw new Unreadable("it is too large to read before the call");
      const next = await iterator.next();
      if (next.done) {
        ended = true;
      } else {
        chunks.push(next.value);
        have += next.value.length;
        taken += next.value.length;
      }
    }
    pending = chunks.length === 1 ? pending : Buffer.concat(chunks);
  };
  return {
    async read(length) {
      await fill(length);
      if (pending.length === 0) return undefined;
      if (pending.length < length) throw new Unreadable("it ends in the middle of a file");
      const out = pending.subarray(0, length);
      pending = pending.subarray(length);
      return out;
    },
    async skip(length) {
      let left = length;
      while (left > 0) {
        await fill(Math.min(left, 64 * 1024));
        if (pending.length === 0) throw new Unreadable("it ends in the middle of a file");
        const step = Math.min(left, pending.length);
        pending = pending.subarray(step);
        left -= step;
      }
    },
  };
}

function text(buffer: Buffer, start: number, length: number): string {
  const end = buffer.indexOf(0, start);
  return buffer.toString("utf8", start, end < 0 || end > start + length ? start + length : end);
}

function tarNumber(buffer: Buffer, start: number, length: number): number {
  if ((buffer[start] ?? 0) & 0x80) {
    let value = 0;
    for (let index = start + 1; index < start + length; index += 1) value = value * 256 + (buffer[index] ?? 0);
    return value;
  }
  const digits = text(buffer, start, length).trim();
  return digits === "" ? 0 : Number.parseInt(digits, 8);
}

function isZeroBlock(block: Buffer): boolean {
  return block.every((byte) => byte === 0);
}

function hasTarChecksum(block: Buffer): boolean {
  const stored = tarNumber(block, 148, 8);
  let unsigned = 0;
  let signed = 0;
  for (let index = 0; index < BLOCK; index += 1) {
    const byte = index >= 148 && index < 156 ? 0x20 : block[index] ?? 0;
    unsigned += byte;
    signed += byte > 127 ? byte - 256 : byte;
  }
  return Number.isFinite(stored) && (stored === unsigned || stored === signed);
}

function paxRecords(data: Buffer): ReadonlyMap<string, string> {
  const records = new Map<string, string>();
  let at = 0;
  while (at < data.length) {
    const space = data.indexOf(0x20, at);
    const length = space < 0 ? Number.NaN : Number.parseInt(data.toString("latin1", at, space), 10);
    if (!Number.isFinite(length) || length <= 0 || at + length > data.length) break;
    const record = data.toString("utf8", space + 1, at + length - 1);
    const equals = record.indexOf("=");
    if (equals > 0) records.set(record.slice(0, equals), record.slice(equals + 1));
    at += length;
  }
  return records;
}

const TAR_KINDS: Readonly<Record<string, ArchiveMember["kind"]>> = { "0": "file", "\0": "file", "7": "file", "1": "hardlink", "2": "link", "5": "folder", D: "folder" };
const TAR_NO_DATA: ReadonlySet<string> = new Set(["1", "2", "3", "4", "5", "6"]);

async function tarMembers(source: ByteSource, limit: number): Promise<ArchiveListing> {
  const members: ArchiveMember[] = [];
  let metadata: TarMetadata = {};
  for (;;) {
    const header = await nextTarHeader(source);
    if (header === undefined) return { members };
    const { type, stored, block } = header;
    if (TAR_METADATA.has(type)) {
      await readTarMetadata(source, header, metadata);
      continue;
    }
    if (type === "S" && block[482] !== 0) await skipSparseHeaders(source);
    if (type !== "V") {
      members.push(tarMember(type, block, metadata));
      if (members.length > limit) return { unknown: `it holds more than ${limit} files` };
    }
    metadata = {};
    if (!TAR_NO_DATA.has(type)) await source.skip(stored);
  }
}

interface TarHeader {
  readonly type: string;
  readonly size: number;
  readonly stored: number;
  readonly block: Buffer;
}

const TAR_METADATA: ReadonlySet<string> = new Set(["L", "K", "x", "g"]);
interface TarMetadata {
  name?: string;
  link?: string;
  pax?: ReadonlyMap<string, string>;
}

async function nextTarHeader(source: ByteSource): Promise<TarHeader | undefined> {
  let block = await source.read(BLOCK);
  if (block && isZeroBlock(block)) {
    block = await source.read(BLOCK);
    if (block && isZeroBlock(block)) return undefined;
  }
  if (!block) return undefined;
  const size = tarNumber(block, 124, 12);
  const stored = Math.ceil(size / BLOCK) * BLOCK;
  if (!hasTarChecksum(block) || !Number.isSafeInteger(stored)) throw new Unreadable("it is not a tar archive GuardMe can read");
  const type = String.fromCodePoint(block[156] ?? 0);
  if (type === "M" || type === "N") throw new Unreadable("the archive can have more than one part");
  return { type, size, stored, block };
}

async function readTarMetadata(source: ByteSource, { type, size, stored }: TarHeader, metadata: TarMetadata): Promise<void> {
  if (size > MAX_HEADER_DATA) throw new Unreadable("one of its names is too long to read");
  const data = (await source.read(stored))?.subarray(0, size);
  if (data === undefined) throw new Unreadable("it ends in the middle of a file");
  if (type === "L") metadata.name = text(data, 0, data.length);
  else if (type === "K") metadata.link = text(data, 0, data.length);
  else if (type === "x") metadata.pax = paxRecords(data);
}

async function skipSparseHeaders(source: ByteSource): Promise<void> {
  for (;;) {
    const more = await source.read(BLOCK);
    if (more === undefined) throw new Unreadable("it ends in the middle of a file");
    if (more[504] === 0) return;
  }
}

function tarMember(type: string, header: Buffer, metadata: TarMetadata): ArchiveMember {
  const posixNames = text(header, 257, 6) === "ustar" && header[263] === 0x30;
  const prefix = posixNames ? text(header, 345, 155) : "";
  const plain = text(header, 0, 100);
  const name = metadata.pax?.get("GNU.sparse.name") ?? metadata.pax?.get("path") ?? metadata.name ?? (prefix === "" ? plain : `${prefix}/${plain}`);
  const kind = name.endsWith("/") && (type === "0" || type === "\0") ? "folder" : TAR_KINDS[type] ?? "other";
  if (kind !== "link" && kind !== "hardlink") return { name, kind };
  const target = metadata.pax?.get("linkpath") ?? metadata.link ?? text(header, 157, 100);
  return { name, kind, target };
}

const ZIP_END = 0x06054b50;
const ZIP_ENTRY = 0x02014b50;
const ZIP64_LOCATOR = 0x07064b50;
const ZIP64_END = 0x06064b50;
const MAX_ZIP_DIRECTORY = 64 * 1024 * 1024;

async function readAt(handle: FileHandle, position: number, length: number): Promise<Buffer | undefined> {
  if (position < 0 || length < 0) return undefined;
  const buffer = Buffer.alloc(length);
  const { bytesRead } = await handle.read(buffer, 0, length, position);
  return bytesRead === length ? buffer : undefined;
}

async function zipMembers(handle: FileHandle, size: number, limit: number): Promise<ArchiveListing | undefined> {
  const tailLength = Math.min(size, 65_557);
  const tail = await readAt(handle, size - tailLength, tailLength);
  if (tail === undefined) return undefined;
  const end = zipEndOffset(tail);
  if (end < 0) return undefined;
  const endPosition = size - tailLength + end;
  const { count, directorySize, directoryStart } = await zipDirectoryLocation(handle, tail, end, endPosition);
  if (count > limit) return { unknown: `it holds more than ${limit} files` };
  if (directorySize > MAX_ZIP_DIRECTORY) return { unknown: "its list of files is too large to read" };
  const first = await readAt(handle, directoryStart, 4);
  const start = count === 0 || first?.readUInt32LE(0) === ZIP_ENTRY ? directoryStart : endPosition - directorySize;
  const directory = await readAt(handle, start, directorySize);
  if (directory === undefined) return { unknown: "it is not a zip archive GuardMe can read" };
  return zipDirectoryMembers(directory, count);
}

function zipEndOffset(tail: Buffer): number {
  for (let at = tail.length - 22; at >= 0; at -= 1) {
    if (tail.readUInt32LE(at) === ZIP_END && at + 22 + tail.readUInt16LE(at + 20) <= tail.length) return at;
  }
  return -1;
}

async function zipDirectoryLocation(handle: FileHandle, tail: Buffer, end: number, position: number) {
  const count = tail.readUInt16LE(end + 10);
  const directorySize = tail.readUInt32LE(end + 12);
  const directoryStart = tail.readUInt32LE(end + 16);
  if (count !== 0xffff && directorySize !== 0xffffffff && directoryStart !== 0xffffffff) return { count, directorySize, directoryStart };
  const locator = await readAt(handle, position - 20, 20);
  const wide = locator?.readUInt32LE(0) === ZIP64_LOCATOR ? await readAt(handle, Number(locator.readBigUInt64LE(8)), 56) : undefined;
  if (wide?.readUInt32LE(0) !== ZIP64_END) throw new Unreadable("it is not a zip archive GuardMe can read");
  return { count: Number(wide.readBigUInt64LE(32)), directorySize: Number(wide.readBigUInt64LE(40)), directoryStart: Number(wide.readBigUInt64LE(48)) };
}

function zipDirectoryMembers(directory: Buffer, count: number): ArchiveListing {
  const members: ArchiveMember[] = [];
  let at = 0;
  while (members.length < count) {
    if (at + 46 > directory.length || directory.readUInt32LE(at) !== ZIP_ENTRY) return { unknown: "it is not a zip archive GuardMe can read" };
    const nameLength = directory.readUInt16LE(at + 28);
    const name = directory.toString("utf8", at + 46, at + 46 + nameLength);
    const unixMode = directory[at + 5] === 3 ? directory.readUInt32LE(at + 38) >>> 16 : 0;
    const fileKind = (unixMode & 0o170000) === 0o120000 ? "link" : "file";
    const kind = name.endsWith("/") ? "folder" : fileKind;
    members.push({ name, kind });
    at += 46 + nameLength + directory.readUInt16LE(at + 30) + directory.readUInt16LE(at + 32);
  }
  return { members };
}

function startsWith(head: Buffer, ...bytes: readonly number[]): boolean {
  return bytes.every((byte, index) => head[index] === byte);
}

function tarDecompressor(head: Buffer) {
  if (startsWith(head, 0x1f, 0x8b)) return zlib.createGunzip();
  return startsWith(head, 0x28, 0xb5, 0x2f, 0xfd) && typeof zlib.createZstdDecompress === "function" ? zlib.createZstdDecompress() : undefined;
}

export async function listArchive(path: string, limit = MAX_ARCHIVE_MEMBERS): Promise<ArchiveListing> {
  let handle: FileHandle;
  try {
    handle = await open(path, "r");
  } catch {
    return { unknown: "it cannot be opened" };
  }
  try {
    const stats = await handle.stat();
    if (!stats.isFile()) return { unknown: "it is not a file" };
    if (stats.size === 0) return { members: [] };
    const head = (await readAt(handle, 0, Math.min(BLOCK, stats.size))) ?? Buffer.alloc(0);
    if (startsWith(head, 0x50, 0x4b, 0x03, 0x04) || startsWith(head, 0x50, 0x4b, 0x05, 0x06) || startsWith(head, 0x50, 0x4b, 0x07, 0x08)) {
      return (await zipMembers(handle, stats.size, limit)) ?? { unknown: "it is not a zip archive GuardMe can read" };
    }
    const unpack = tarDecompressor(head);
    if (unpack) {
      const input = createReadStream(path);
      const stream = input.pipe(unpack);
      input.on("error", (error) => stream.destroy(error));
      try {
        return await tarMembers(streamSource(stream), limit);
      } finally {
        input.destroy();
        stream.destroy();
      }
    }
    if (head.length === BLOCK && (isZeroBlock(head) || hasTarChecksum(head))) return await tarMembers(fileSource(handle, stats.size), limit);
    return (await zipMembers(handle, stats.size, limit)) ?? { unknown: UNREAD_FORMAT };
  } catch (error) {
    return { unknown: error instanceof Unreadable ? error.message : "it cannot be read to its end" };
  } finally {
    await handle.close();
  }
}
