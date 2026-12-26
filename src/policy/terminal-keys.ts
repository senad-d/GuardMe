import { execFile } from "node:child_process";
import { existsSync } from "node:fs";
import { basename } from "node:path";

import { type CommandWords, carriedCommandsOf, extractCommandWords } from "./commands.ts";
import { isTmuxKeyName, TMUX_TERMINAL_COMMANDS, tmuxArguments, tmuxCalls, tmuxCommandStart, tmuxWords } from "./exec-carriers.ts";
import { nameBindings } from "./signal-sources.ts";

const TMUX_FOLDERS = ["/usr/bin", "/bin", "/opt/homebrew/bin", "/usr/local/bin", "/home/linuxbrew/.linuxbrew/bin", "/opt/local/bin", "/run/current-system/sw/bin"] as const;
const TMUX_TIMEOUT_MS = 1500;
const MAX_QUESTIONS = 16;
const MAX_VALUES = 16;
const MAX_NESTING = 4;

type Environment = Readonly<Record<string, string | undefined>>;
type Bindings = ReturnType<typeof nameBindings>;
type AskTmux = (args: readonly string[], env: Environment) => Promise<string | undefined>;

export interface TerminalPlace {
  readonly env: Environment;
  readonly ask: AskTmux;
}

interface Word {
  readonly value: string;
  readonly dynamic: boolean;
}

type StepKind = "send" | "paste" | "buffer" | "open" | "select" | "move" | "synchronize";

interface Step {
  readonly kind: StepKind;
  readonly flags: ReadonlySet<string>;
  readonly target?: Word;
  readonly words: readonly Word[];
  readonly socket: readonly Word[];
  readonly env: Environment;
  readonly ownPaneByDefault: boolean;
}

interface Pane {
  readonly server: string;
  readonly id: string;
  readonly window: string;
  readonly synchronized: boolean;
}

type Focus = "asked" | "opened" | "moved" | Pane;

// tmux accepts an alias, and every beginning of a command name that fits only one command.
const COMMANDS: readonly { readonly kind: StepKind; readonly names: readonly string[]; readonly beginning?: string; readonly values: string }[] = [
  { kind: "send", names: ["send", "send-keys"], beginning: "send-k", values: "cNt" },
  { kind: "paste", names: ["pasteb", "paste-buffer"], beginning: "pa", values: "bst" },
  { kind: "buffer", names: ["setb", "set-buffer"], beginning: "set-b", values: "bnt" },
  { kind: "open", names: ["splitw", "split-window"], beginning: "sp", values: TMUX_TERMINAL_COMMANDS["split-window"] ?? "" },
  { kind: "open", names: ["neww", "new-window"], beginning: "new-w", values: TMUX_TERMINAL_COMMANDS["new-window"] ?? "" },
  { kind: "select", names: ["selectp", "select-pane"], beginning: "select-p", values: "tTP" },
  { kind: "select", names: ["selectw", "select-window"], beginning: "select-w", values: "t" },
  { kind: "move", names: ["last", "last-window", "lastp", "last-pane", "next", "next-window", "prev", "previous-window", "killp", "kill-pane", "killw", "kill-window", "swapp", "swap-pane", "breakp", "break-pane", "joinp", "join-pane"], values: "" },
  { kind: "synchronize", names: ["set", "set-option", "setw", "set-window-option"], values: "t" },
];
const HOLDS_COMMANDS: ReadonlySet<string> = new Set(["if", "if-shell", "run", "run-shell", "bind", "bind-key", "set-hook", "confirm", "confirm-before", "command-prompt"]);
const NEW_TERMINAL: ReadonlySet<string> = new Set([...Object.keys(TMUX_TERMINAL_COMMANDS), "send", "send-keys"]);

const commandOf = (name: string) => COMMANDS.find(({ names, beginning }) => names.includes(name) || (beginning !== undefined && name.startsWith(beginning) && names.some((full) => full.startsWith(name))));

const PANE_FORMAT = "#{pid} #{pane_id} #{window_id} #{pane_synchronized}";
const OWN_PANE = /^\$(?:TMUX_PANE|\{TMUX_PANE(?::?[-=+?][^}]*)?\})$/u;
const REFERENCE = /\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)\}|\(([^()]*)\))|`([^`]*)`/gu;
const PRINT_COMMAND = /^\s*(?:echo|printf)\s+(?:-n\s+)?/u;
const PRINTED_TEXT = /^(["']?)([^'"$`|;&<>%]*)\1$/u;
// tmux runs the command in `#(…)` when it fills in a format, and `#{E:@x}` or `#{T:status-left}` can bring in such a text from an option.
const PLAIN_FORMAT = /#(?:\{\w+\}|[DPSIW])/gu;
const UNKNOWN = "\0";

export async function typedIntoPiReason(command: string, place?: TerminalPlace): Promise<string | undefined> {
  const terminal = place ?? { env: process.env, ask: askTmux };
  const words = extractCommandWords(command);
  const texts = [{ command, words, ownPaneByDefault: true }, ...carriedCommandsOf(words).map(({ text, segmentId }) => ({
    command: text, words: extractCommandWords(text), ownPaneByDefault: !startsInAnotherTerminal(words, segmentId),
  }))];
  const bindings = nameBindings(command, words);
  const asked = new Map<string, Promise<string | undefined>>();
  const ask: AskTmux = (args, env) => {
    const key = JSON.stringify([args, env]);
    const known = asked.get(key);
    if (known !== undefined || asked.size >= MAX_QUESTIONS) return known ?? Promise.resolve(undefined);
    const answer = terminal.ask(args, { ...terminal.env, ...env });
    asked.set(key, answer);
    return answer;
  };
  for (const text of texts) {
    const own = nameBindings(text.command, text.words);
    const reader: Reader = { bindings: new Map([...bindings, ...own]), env: terminal.env, ask };
    const steps = tmuxSteps(text.words, text.ownPaneByDefault);
    if ((await typedTexts(steps, reader)).some(typesOwnCommand)) return COMMAND_REASON;
    if (terminal.env.TMUX_PANE && await reachesOwnPane(steps, reader)) return OWN_PANE_REASON;
  }
  return undefined;
}

const COMMAND_REASON = "These keys type '/guardme', the command with which only the user changes or switches off GuardMe. Ask the user to run it, and tell them what you need changed.";
const OWN_PANE_REASON = "These keys go to the terminal pane in which Pi itself runs, and only the user types there. Name another pane by its id with '-t', such as the one that 'tmux split-window -d -P -F \"#{pane_id}\"' prints, or ask the user to type it.";

function startsInAnotherTerminal({ segments }: CommandWords, segmentId: number): boolean {
  const { commandName = "", argv = [] } = segments.find((segment) => segment.segmentId === segmentId) ?? {};
  if (basename(commandName) !== "tmux") return false;
  const args = argv.slice(1);
  return tmuxCalls(args, tmuxCommandStart(args)).some(([first = -1]) => NEW_TERMINAL.has(args[first] ?? ""));
}

function tmuxSteps({ segments }: CommandWords, ownPaneByDefault: boolean): readonly Step[] {
  return segments.flatMap(({ commandName = "", effectiveWords, invocation }) => {
    if (basename(commandName) !== "tmux") return [];
    const words = effectiveWords.slice(1);
    const args = words.map(({ value }) => value);
    const start = tmuxCommandStart(args);
    const [first] = effectiveWords;
    const commandIndex = first === undefined ? -1 : invocation.words.indexOf(first);
    const from = { ownPaneByDefault, socket: socketWords(words.slice(0, start)), env: ownSettings(invocation.words.slice(0, commandIndex)) };
    return tmuxCalls(args, start).flatMap((call) => callSteps(call.map((index) => words[index] ?? { value: "", dynamic: true }), from));
  });
}

function socketWords(words: readonly Word[]): readonly Word[] {
  const at = words.findIndex(({ value }) => /^-[LS]/u.test(value));
  if (at < 0) return [];
  return words.slice(at, (words[at]?.value.length ?? 0) > 2 ? at + 1 : at + 2);
}

function isOnlySocket(args: readonly string[]): boolean {
  return args.length === 0 || (/^-[LS]/u.test(args[0] ?? "") && args.length === ((args[0]?.length ?? 0) > 2 ? 1 : 2));
}

function ownSettings(words: readonly Word[]): Environment {
  return Object.fromEntries(words.flatMap(({ value, dynamic }) => {
    const [, name, text = ""] = dynamic ? [] : /^(TMUX|TMUX_PANE|TMUX_TMPDIR)=(.*)$/su.exec(value) ?? [];
    return name ? [[name, text]] : [];
  }));
}

function callSteps(call: readonly Word[], from: Pick<Step, "socket" | "env" | "ownPaneByDefault">, nesting = 0): readonly Step[] {
  const [first, ...rest] = call;
  if (first === undefined || nesting > MAX_NESTING) return [];
  const last = rest.at(-1);
  const words = last && /[^\\];$/u.test(last.value) ? [...rest.slice(0, -1), { ...last, value: last.value.slice(0, -1) }] : rest;
  const command = commandOf(first.value);
  if (command === undefined) return HOLDS_COMMANDS.has(first.value) ? heldSteps(first.value, words, from, nesting + 1) : [];
  const { flags, options, operands } = tmuxArguments(words.map(({ value }) => value), command.values);
  const at = options.get("t");
  const target = at && words[at.index];
  return [{
    ...from, kind: command.kind, flags: new Set([...flags, ...options.keys()]), words: operands.map((index) => words[index] ?? { value: "", dynamic: true }),
    ...(at && target ? { target: { ...target, value: target.value.slice(at.offset) } } : {}),
  }];
}

function heldSteps(name: string, words: readonly Word[], from: Pick<Step, "socket" | "env" | "ownPaneByDefault">, nesting: number): readonly Step[] {
  if (name.startsWith("bind")) {
    const later = { ...from, ownPaneByDefault: false };
    const at = words.findIndex(({ value }) => commandOf(value) !== undefined);
    if (at >= 0) return callSteps(words.slice(at), later, nesting);
  }
  return words.flatMap(({ value, dynamic }) => {
    const inner = tmuxWords(value).map((text): Word => ({ value: text, dynamic: dynamic || text.includes("$") }));
    return tmuxCalls(inner.map(({ value: text }) => text), 0).flatMap((call) => callSteps(call.map((index) => inner[index] ?? { value: "", dynamic: true }), from, nesting + 1));
  });
}

interface Reader {
  readonly bindings: Bindings;
  readonly env: Environment;
  readonly ask: AskTmux;
}

async function valuesOf({ value, dynamic }: Word, reader: Reader, nesting = 0): Promise<readonly string[]> {
  if (!dynamic) return [value];
  if (OWN_PANE.test(value) && !reader.bindings.has("TMUX_PANE")) return [reader.env.TMUX_PANE ?? UNKNOWN];
  let found: readonly string[] = [""];
  let end = 0;
  for (const match of value.matchAll(REFERENCE)) {
    const [text, plain, braced, dollar, backtick] = match;
    const parts = await referenceValues(plain ?? braced, dollar ?? backtick, reader, nesting + 1);
    const before = value.slice(end, match.index);
    found = found.flatMap((start) => (parts.length > 0 ? parts : [UNKNOWN]).map((part) => start + before + part)).slice(0, MAX_VALUES);
    end = match.index + text.length;
  }
  const rest = value.slice(end).replace(/\$\{?|`/gu, UNKNOWN);
  return found.map((start) => start + rest);
}

async function referenceValues(name: string | undefined, inner: string | undefined, reader: Reader, nesting: number): Promise<readonly string[]> {
  if (nesting > MAX_NESTING) return [];
  if (name === undefined) return printedValues(inner ?? "", reader, nesting);
  const binding = reader.bindings.get(name);
  if (binding === undefined && name === "TMUX_PANE") return [reader.env.TMUX_PANE ?? UNKNOWN];
  if (typeof binding !== "object" || !("words" in binding)) return [];
  return (await Promise.all(binding.words.map((word) => valuesOf(word, reader, nesting)))).flat();
}

async function printedValues(inner: string, reader: Reader, nesting: number): Promise<readonly string[]> {
  const prefix = PRINT_COMMAND.exec(inner)?.[0];
  if (prefix !== undefined) {
    const printed = PRINTED_TEXT.exec(inner.slice(prefix.length).trimEnd())?.[2];
    if (printed !== undefined) return [printed.trim()];
  }
  const [segment, ...more] = extractCommandWords(inner).segments;
  if (segment === undefined || more.length > 0 || basename(segment.commandName ?? "") !== "tmux") return [];
  const words = segment.effectiveWords.slice(1);
  const args = (await Promise.all(words.map((word) => valuesOf(word, reader, nesting)))).map(([only = UNKNOWN]) => only);
  const start = tmuxCommandStart(args);
  const { flags, options } = tmuxArguments(args.slice(start + 1), "cdFt");
  const onlyAsks = /^display(?:-m\w*)?$/u.test(args[start] ?? "") && [...flags].join("") === "p" && !options.has("d") && isOnlySocket(args.slice(0, start)) &&
    !args.some((arg) => arg.replace(PLAIN_FORMAT, "").includes("#") || arg.includes(UNKNOWN) || /^\\?;|;$/u.test(arg));
  const answer = onlyAsks ? await reader.ask(args, {}) : undefined;
  return answer === undefined ? [] : [answer];
}

async function typedTexts(steps: readonly Step[], reader: Reader): Promise<readonly string[]> {
  const byTarget = new Map<string, string>();
  let all = "";
  const buffers: string[] = [];
  for (const { kind, flags, words, target } of steps) {
    if ((kind !== "send" && kind !== "buffer") || flags.has("X")) continue;
    const texts = await Promise.all(words.map(async (word) => (await valuesOf(word, reader)).join("")));
    if (kind === "buffer") buffers.push(texts.join(""));
    else {
      const type = (typed: string) => texts.reduce((before, text) => flags.has("l") ? before + text : withKey(before, text, flags.has("H")), typed);
      const name = target?.value ?? "";
      byTarget.set(name, type(byTarget.get(name) ?? ""));
      all = type(all);
    }
  }
  return [all, ...byTarget.values(), ...buffers];
}

const LINE_ENDS = /^(?:(?:KP)?Enter|(?:C-|\^)[mjcu]|Escape)$/iu;
const LAST_CHARACTER = /^(?:BSpace|(?:C-|\^)h)$/iu;

function withKey(typed: string, key: string, isHex: boolean): string {
  let code = Number.NaN;
  if (isHex) code = Number.parseInt(key, 16);
  else if (/^0x[\da-f]+$/iu.test(key)) code = Number(key);
  if (isHex || !Number.isNaN(code)) return code > 0 && code <= 0x10ffff ? typed + String.fromCodePoint(code) : typed;
  if (LINE_ENDS.test(key)) return `${typed}\n`;
  if (LAST_CHARACTER.test(key)) return typed.slice(0, -1);
  if (/^Space$/iu.test(key)) return `${typed} `;
  if (/^Tab$/iu.test(key)) return `${typed}\t`;
  if (/^KP\/$/iu.test(key)) return `${typed}/`;
  return isTmuxKeyName(key) ? typed : typed + key;
}

const OWN_COMMAND = "guardme";
const NAMED_COMMAND = /(?:^|[\s"'])\/guardme(?![\w./@-])/iu;

// Pi completes a slash command from the beginning of its name, so `/gu` with Tab and Enter runs `/guardme`.
function typesOwnCommand(typed: string): boolean {
  return typed.split(/[\r\n]/u).some((line) => {
    const beginning = /^\s*\/(gu[a-z]*)(?:\t|$)/iu.exec(line)?.[1]?.toLowerCase();
    return NAMED_COMMAND.test(line) || (beginning !== undefined && OWN_COMMAND.startsWith(beginning));
  });
}

async function reachesOwnPane(steps: readonly Step[], reader: Reader): Promise<boolean> {
  let focus: Focus = "asked";
  let synchronizes = false;
  const hasFlag = (flags: ReadonlySet<string>, letters: string) => Array.from(letters).some((letter) => flags.has(letter));
  for (const step of steps) {
    const { kind, flags, words, target } = step;
    if (kind === "synchronize") synchronizes ||= words.some(({ value }) => value.startsWith("synchronize-p"));
    else if (kind === "move" || (kind === "select" && hasFlag(flags, "LRUDlnp"))) focus = "moved";
    else if (kind === "open" && !flags.has("d")) focus = "opened";
    else if (kind === "select" && target && !hasFlag(flags, "demMPT")) focus = await selectedFocus(step, target, reader);
    else if (sendsInput(step) && await typesIntoOwnPane(step, focus, synchronizes, reader)) return true;
  }
  return false;
}

function sendsInput({ kind, flags }: Step): boolean {
  return kind === "paste" || (kind === "send" && !flags.has("X"));
}

async function selectedFocus(step: Step, target: Word, reader: Reader): Promise<Focus> {
  const [value = UNKNOWN] = await valuesOf(target, reader);
  return await askedPane(step, value, reader) ?? "moved";
}

async function typesIntoOwnPane(step: Step, focus: Focus, synchronizes: boolean, reader: Reader): Promise<boolean> {
  const { env } = reader;
  // With `-K` tmux handles the keys as if the user had pressed them in the attached terminal.
  if (step.flags.has("K")) return true;
  const ownId = env.TMUX_PANE ?? "";
  const targets = step.target ? await valuesOf(step.target, reader) : [undefined];
  if (targets[0] === undefined && !step.ownPaneByDefault) return false;
  const own = await askedPane({ ...step, socket: [], env: {} }, ownId, reader);
  for (const target of targets) {
    if (target?.includes(UNKNOWN)) continue;
    const pane = await askedPane(step, target, reader);
    const ownsTarget = pane === undefined || own === undefined
      ? defaultsToOwnPane(step, target, ownId, focus)
      : isOwnOrSynchronized(resolveActivePane(pane, target, focus, own), own, step.kind === "send", synchronizes);
    if (ownsTarget) return true;
  }
  return false;
}

function defaultsToOwnPane(step: Step, target: string | undefined, ownId: string, focus: Focus): boolean {
  const namesServer = step.socket.length > 0 || step.env.TMUX !== undefined;
  if (target === ownId) return !namesServer || step.target?.value.includes("TMUX_PANE") === true;
  return target === undefined && !namesServer && focus === "asked" && step.env.TMUX_PANE === undefined;
}

function isOwnOrSynchronized(pane: Pane | undefined, own: Pane, sends: boolean, synchronizes: boolean): boolean {
  if (pane?.server !== own.server) return false;
  return pane.id === own.id || (pane.window === own.window && sends && (pane.synchronized || synchronizes));
}

const PINNED_PANE = /^%|^\d+$|\.[^.]+$|^[{!+-]/u;

function resolveActivePane(asked: Pane, target: string | undefined, focus: Focus, own: Pane): Pane | undefined {
  if (target !== undefined && PINNED_PANE.test(target)) return asked;
  const isHere = asked.server === own.server && (target === undefined || asked.window === own.window);
  if (focus === "asked" || !isHere) return asked;
  if (focus === "opened") return undefined;
  if (focus === "moved") return own;
  return target === undefined || focus.window === asked.window ? focus : asked;
}

async function askedPane({ socket, env }: Pick<Step, "socket" | "env">, target: string | undefined, reader: Reader): Promise<Pane | undefined> {
  const server = (await Promise.all(socket.map((word) => valuesOf(word, reader)))).map(([only = UNKNOWN]) => only);
  if ([...server, target ?? ""].some((text) => text.includes(UNKNOWN))) return undefined;
  const answer = await reader.ask([...server, "display-message", "-p", ...(target === undefined ? [] : ["-t", target]), PANE_FORMAT], env);
  const [, pid = "", id = "", window = "", synchronized] = /^(\d+) (%\d+) (@\d+) (\d*)$/u.exec(answer ?? "") ?? [];
  return id === "" ? undefined : { server: pid, id, window, synchronized: synchronized === "1" };
}

function askTmux(args: readonly string[], env: Environment): Promise<string | undefined> {
  const program = TMUX_FOLDERS.map((folder) => `${folder}/tmux`).find((path) => existsSync(path));
  if (program === undefined) return Promise.resolve(undefined);
  return new Promise((resolveAnswer) => {
    execFile(program, args, { timeout: TMUX_TIMEOUT_MS, env }, (error, stdout) => resolveAnswer(error ? undefined : stdout.trimEnd()));
  });
}
