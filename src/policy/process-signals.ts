import { userInfo } from "node:os";
import { basename } from "node:path";

import { type CommandWords, type ExecutableCommandSegment, extractCommandWords } from "./commands.ts";
import type { NormalizePolicyPathOptions } from "./paths.ts";
import { type ProcessTable, otherPiSessions, output, processTable } from "./process-table.ts";
import { segmentFolders } from "./shell-target-facts.ts";
import type { ShellWord } from "./shell-words.ts";
import { type IdScope, assignedWord, idScope, inputText, nameBindings, wordIds } from "./signal-sources.ts";

const PGREP = "/usr/bin/pgrep";
const MAX_LABEL = 80;

export interface SignalCall {
  readonly ids: readonly string[];
  readonly names: readonly string[];
  readonly search?: readonly string[];
  readonly given?: readonly ShellWord[];
  readonly segment?: ExecutableCommandSegment;
  readonly fedTo?: ExecutableCommandSegment;
}

export interface OwnProcesses {
  readonly ids: ReadonlySet<number>;
  readonly groups: ReadonlySet<number>;
  readonly names: ReadonlySet<string>;
}

const SIGNAL_NAMES: ReadonlySet<string> = new Set([
  "HUP", "INT", "QUIT", "ILL", "TRAP", "ABRT", "EMT", "IOT", "BUS", "FPE", "KILL", "USR1", "USR2", "SEGV", "SYS", "PIPE", "ALRM", "TERM", "STKFLT",
  "CHLD", "CONT", "STOP", "TSTP", "TTIN", "TTOU", "URG", "XCPU", "XFSZ", "VTALRM", "PROF", "WINCH", "IO", "POLL", "PWR", "INFO",
]);

function shortSignal(word: string): string | undefined {
  if (!word.startsWith("-")) return undefined;
  const signal = word.slice(1);
  if (/^\d+$/u.test(signal)) return signal;
  const name = signal.replace(/^SIG/iu, "");
  // Keep the Unicode case folding of the signal-name matcher.
  return /^[a-z\d]+$/iu.test(name) && SIGNAL_NAMES.has(name.toLowerCase().toUpperCase()) ? signal : undefined;
}

export function signalCalls(command: string, commandWords: CommandWords = extractCommandWords(command)): readonly SignalCall[] {
  const { segments } = commandWords;
  const assigned = (words: readonly ShellWord[]) => {
    const bindings = nameBindings(command, commandWords);
    return words.map((word) => assignedWord(word, bindings));
  };
  return segments.flatMap((segment, index) => {
    const { commandName = "", effectiveWords, sourceKind } = segment;
    const words = effectiveWords.slice(1);
    switch (basename(commandName)) {
      case "kill": {
        const call = killCall(words);
        const fedTo = call.given && sourceKind === "wrapper" ? segments.slice(0, index).reverse().find(({ commandName: name }) => name === "xargs") : undefined;
        return [{ ...call, segment, ...(fedTo ? { fedTo } : {}) }];
      }
      case "pkill": return [{ ...pkillCall(assigned(words).map(ownUserWord)), segment }];
      case "killall": return [killallCall(assigned(words))];
      default: return [];
    }
  });
}

const NO_SIGNAL: SignalCall = { ids: [], names: [] };

function killCall(words: readonly ShellWord[]): SignalCall {
  const [first = "", second = ""] = words.map(({ value }) => value);
  if (/^-[lL]/u.test(first)) return NO_SIGNAL;
  const named = first === "-s" || first === "-n" || first === "--signal";
  const dynamicShortSignal = words[0]?.dynamic && /^-[$`]/u.test(first) ? "given" : undefined;
  const signal = named ? second : shortSignal(first) ?? dynamicShortSignal;
  if (signal === "0") return NO_SIGNAL;
  const afterShortSignal = signal === undefined ? 0 : 1;
  const targets = words.slice(named ? 2 : afterShortSignal);
  return { ...NO_SIGNAL, ids: targets.flatMap(signalIds), given: targets.filter((target) => target.dynamic && signalIds(target).length === 0) };
}

function signalIds({ value, dynamic }: ShellWord): readonly string[] {
  if (/^\$(?:PPID|\{PPID\})$/u.test(value)) return ["$PPID"];
  return !dynamic && /^-?\d+$/u.test(value) ? [value] : [];
}

// `pgrep` takes the options with which `pkill` picks processes. The ones that only `pkill` has are left out.
const PKILL_ONLY_LETTERS = /[Ice]/gu;
const PKILL_VALUE_LETTERS = /[dFgGPrstuUqO]/u;
const PKILL_PRINTS_AND_EXITS = /^(?:-h|--help|-V|--version)$/u;

const OWN_USER = /^\$(?:USER|LOGNAME|\{USER\}|\{LOGNAME\}|\(\s*(?:whoami|id -un)\s*\))$/u;
const OWN_USER_ID = /^\$(?:E?UID|\{E?UID\}|\(\s*id -u\s*\))$/u;

function ownUserWord(word: ShellWord): ShellWord {
  const [, option = "", value = ""] = word.dynamic ? /^(-[uU])?(.*)$/su.exec(word.value) ?? [] : [];
  if (OWN_USER.test(value)) return { ...word, value: `${option}${userInfo().username}`, dynamic: false };
  if (OWN_USER_ID.test(value)) return { ...word, value: `${option}${userInfo().uid}`, dynamic: false };
  return word;
}

function pkillCall(words: readonly ShellWord[]): SignalCall {
  const search: string[] = [];
  for (let index = 0; index < words.length; index += 1) {
    const { value, dynamic } = words[index] ?? { value: "", dynamic: true };
    if (dynamic || PKILL_PRINTS_AND_EXITS.test(value)) return NO_SIGNAL;
    const signal = value === "--signal" ? words[++index]?.value : inlinePkillSignal(value);
    if (signal === "0") return NO_SIGNAL;
    if (signal !== undefined || /^--(?:echo|count|queue=.*)$/u.test(value)) continue;
    const { argument, queues } = pgrepArgument(value);
    if (argument !== undefined) search.push(argument);
    if (queues) index += 1;
  }
  return search.length > 0 ? { ...NO_SIGNAL, search } : NO_SIGNAL;
}

function inlinePkillSignal(value: string): string | undefined {
  const prefix = "--signal=";
  return value.startsWith(prefix) ? value.slice(prefix.length) : shortSignal(value);
}

// `pkill -q VALUE` sends a value with the signal.
function pgrepArgument(value: string): { readonly argument?: string; readonly queues?: true } {
  if (value === "--queue") return { queues: true };
  if (!/^-[A-Za-z]/u.test(value)) return { argument: value };
  const valueAt = value.search(PKILL_VALUE_LETTERS);
  const isQueue = value[valueAt] === "q";
  const flags = value.slice(0, valueAt < 0 ? undefined : valueAt).replace(PKILL_ONLY_LETTERS, "");
  const rest = valueAt < 0 || isQueue ? "" : value.slice(valueAt);
  const argument = flags + rest;
  return { ...(argument === "-" ? {} : { argument }), ...(isQueue && valueAt === value.length - 1 ? { queues: true } : {}) };
}

function killallCall(words: readonly ShellWord[]): SignalCall {
  return { ...NO_SIGNAL, names: words.flatMap(({ value, dynamic }) => dynamic || value.startsWith("-") ? [] : [value]) };
}

export const UNKNOWN_REACH_REASON = "GuardMe could not find out which processes this signal reaches, and it may stop the session. Check the options of the command, or name the process you started by its own process id, such as '$!' or a pid file.";

interface SignalTarget {
  readonly label: string;
  readonly ids: readonly string[];
}

// bash replaces itself with the last command of `bash -c`, so `$PPID` of a script can be Pi as well. Under npm it is the shell of npm.
export async function ownSignalReason(command: string, runsUnderPi: boolean, place?: NormalizePolicyPathOptions): Promise<string | undefined> {
  const words = extractCommandWords(command);
  const calls = signalCalls(command, words).filter(({ ids, names, search, given, fedTo }) => ids.length + names.length + (given?.length ?? 0) > 0 || search || fedTo);
  if (calls.length === 0) return undefined;
  try {
    const scope = idScope(command, words, place ?? { cwd: process.cwd() }, runsUnderPi ? String(process.pid) : undefined);
    const targets: SignalTarget[] = [];
    for (const call of calls) targets.push(...await signalTargets(call, scope));
    return await reachReason(targets, calls.flatMap(({ names }) => names), runsUnderPi);
  } catch {
    return UNKNOWN_REACH_REASON;
  }
}

async function signalTargets({ ids, search, given = [], segment, fedTo }: SignalCall, scope: IdScope): Promise<readonly SignalTarget[]> {
  const typed = ids.map((id) => ({ label: `'${id}'`, ids: [id] }));
  const found = search ? [{ label: "This name or pattern", ids: await matchingProcesses(search, segment ? segmentFolders(scope.words, segment.segmentId, scope.place) : [scope.place.cwd]) }] : [];
  const resolved = segment ? await Promise.all(given.map(async (word) => ({ label: `'${word.value.slice(0, MAX_LABEL)}'`, ids: await wordIds(word, segment, scope) }))) : [];
  const fed = fedTo ? [{ label: "A process id in this list", ids: await fedIds(fedTo, given, scope) }] : [];
  return [...typed, ...found, ...resolved, ...fed].filter(({ ids: reached }) => reached.length > 0);
}

async function fedIds(xargs: ExecutableCommandSegment, given: readonly ShellWord[], scope: IdScope): Promise<readonly string[]> {
  const listed = (await inputText(xargs, scope) ?? "").split(/\s+/u);
  const replaced = replacedText(xargs.effectiveWords.slice(1).map(({ value }) => value));
  const ids = replaced === undefined ? listed : given.flatMap(({ value }) => value.includes(replaced) ? listed.map((id) => value.replaceAll(replaced, id)) : []);
  return ids.filter((id) => /^-?\d+$/u.test(id));
}

// `xargs -I TEXT` puts each name where TEXT stands. BSD calls the same `-J`, and GNU also knows `-i` and `--replace` with `{}` as the text.
function replacedText(words: readonly string[]): string | undefined {
  const at = words.findIndex((word) => /^(?:-[IJi]|--replace(?:=|$))/u.test(word));
  const [, option, attached = ""] = /^(-[IJi]|--replace)=?(.*)$/u.exec(words[at] ?? "") ?? [];
  if (option === undefined || attached) return attached || undefined;
  return option === "-I" || option === "-J" ? words[at + 1] : "{}";
}

export async function reachReason(targets: readonly SignalTarget[], names: readonly string[], runsUnderPi: boolean): Promise<string | undefined> {
  if (targets.length + names.length === 0) return undefined;
  const table = await processTable();
  const own = await ownProcesses(table);
  const ownTarget = targets.find(({ ids }) => ids.some((id) => matchesOwnSignalId(id, own, runsUnderPi)))?.label;
  const ownName = names.find((name) => own.names.has(name));
  if (ownTarget ?? ownName) return signalReason(ownTarget ?? `'${ownName}'`);
  const others = await otherPiSessions(table, own.ids);
  const otherTarget = targets.find(({ ids }) => ids.some((id) => matchesOtherSignalId(id, others)))?.label;
  const otherName = names.find((name) => [...others.values()].some((other) => other.name === name));
  return otherTarget ?? otherName ? otherSessionReason(otherTarget ?? `'${otherName}'`) : undefined;
}

function matchesOwnSignalId(id: string, own: OwnProcesses, runsUnderPi: boolean): boolean {
  if (id === "$PPID" || id === "-$PGID") return runsUnderPi;
  if (id === "-1") return true;
  return id.startsWith("-") ? own.groups.has(-Number(id)) : own.ids.has(Number(id));
}

function matchesOtherSignalId(id: string, others: ProcessTable): boolean {
  return id.startsWith("-") ? [...others.values()].some(({ group }) => group === -Number(id)) : others.has(Number(id));
}

function signalReason(target: string): string {
  return `${target} reaches Pi itself or a process that runs it, so this signal would stop the session. Name the process you started by its own process id, such as '$!' or a pid file, or by a pattern that only it matches.`;
}

function otherSessionReason(target: string): string {
  return `${target} reaches another Pi session, which this session did not start, so this signal would stop the work of someone else. Leave it running, and name the process you started by its own process id, such as '$!'. If you started that Pi in a terminal session of your own, close that one instead, such as with 'tmux kill-session -t NAME'.`;
}

export async function ownProcesses(table?: ProcessTable): Promise<OwnProcesses> {
  const processes = table ?? await processTable();
  const ids = new Set<number>();
  const groups = new Set<number>();
  const names = new Set<string>();
  for (let id = process.pid; id > 0 && !ids.has(id);) {
    ids.add(id);
    const found = processes.get(id);
    if (!found) break;
    if (found.group > 0) groups.add(found.group);
    names.add(basename(found.name));
    id = found.parent;
  }
  ids.add(process.ppid);
  return { ids, groups, names };
}

// `pkill -F FILE` reads its file from the folder in which it runs.
async function matchingProcesses(search: readonly string[], folders: readonly string[]): Promise<readonly string[]> {
  const cwds = search.some((word) => /^-[A-Za-z]*F|^--pidfile/u.test(word)) ? folders : [undefined];
  const found = await Promise.all(cwds.map((cwd) => output(PGREP, search, cwd === undefined ? undefined : { cwd })));
  return found.flatMap((text) => [...text.matchAll(/^\d+/gmu)].map(([id]) => id));
}
