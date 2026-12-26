import { posix } from "node:path";

import type { ExecutableCommandSegment } from "./commands.ts";
import { spellArgument } from "./exec-carriers.ts";
import type { ShellWord } from "./shell-words.ts";

interface Values {
  readonly of: ReadonlyMap<string, readonly string[]>;
  readonly use: "program" | "path";
}

const MAX_VALUES = 32;
const MAX_LENGTH = 4000;
const SETTERS: ReadonlySet<string> = new Set(["export", "declare", "typeset", "local", "readonly"]);
const ASSIGNMENT = /^([A-Za-z_]\w*)(\+?)=(.*)$/su;
const EXPANSION_MARKER = /\$[\w{(]|`/gu;
const PLAIN_EXPANSION = /\$([A-Za-z_]\w*)/uy;
const BRACED_NAME = /\$\{([A-Za-z_]\w*)(?:\[[^\]]*\])?/uy;
const BRACED_END = /(?::?([-=+])([^{}]*))?\}/uy;
const DOLLAR_COMMAND = /\$\(([^()]*)\)/uy;
const BACKTICK_COMMAND = /`([^`]*)`/uy;
const UNREAD_NAME = "$_";
const PLAIN = /^[\w@%+=:,./~ -]*$/u;
const READ_WHOLE: ReadonlySet<string> = new Set(["tar", "gtar", "bsdtar", "unzip"]);

export function loopsOf(idleWords: readonly ShellWord[]): readonly (readonly [string, readonly ShellWord[]])[] {
  const loops: (readonly [string, readonly ShellWord[]])[] = [];
  for (const [index, word] of idleWords.entries()) {
    if (word.dynamic || !/^(?:for|select)$/u.test(word.value) || idleWords[index + 2]?.value !== "in") continue;
    const rest = idleWords.slice(index + 3);
    const end = rest.findIndex(({ value, dynamic }) => !dynamic && /^(?:for|select)$/u.test(value));
    loops.push([idleWords[index + 1]?.value ?? "", end < 0 ? rest : rest.slice(0, end)]);
  }
  return loops;
}

export function programTexts(segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[], handed: readonly { readonly text: string; readonly segmentId: number }[]): readonly { readonly text: string; readonly segmentId: number }[] {
  const isOpen = ({ text }: { readonly text: string }) => /[$`]/u.test(text);
  const templates = [...segments.flatMap((segment) => templatesOf(segment).map((text) => ({ text, segment }))), ...handed.map(({ text, segmentId }) => ({ text, segment: { segmentId } }))].filter(isOpen);
  const calls = segments.flatMap((segment) => wholeCallOf(segment).map((text) => ({ text, segmentId: segment.segmentId }))).filter(isOpen);
  const values = templates.length > 0 ? assignedValues(segments, idleWords, "program") : undefined;
  const paths = calls.length > 0 ? assignedValues(segments, idleWords, "path") : undefined;
  return [
    ...values === undefined ? [] : templates.flatMap(({ text, segment }) => {
      const words = "effectiveWords" in segment && segment.effectiveWords[0]?.dynamic ? segment.effectiveWords.slice(1).map((word) => spelled(word, values)) : [];
      return otherTexts(text, values).map((program) => ({ text: [program, ...words].join(" "), segmentId: segment.segmentId }));
    }),
    ...paths === undefined ? [] : calls.flatMap(({ text, segmentId }) => otherTexts(text, paths).map((call) => ({ text: call, segmentId }))),
  ];
}

const otherTexts = (text: string, values: Values) => filled(text, values).filter((found) => found !== text && found.trim() !== "");

function wholeCallOf({ commandName = "", effectiveWords, programSource }: ExecutableCommandSegment): readonly string[] {
  const [program, ...args] = effectiveWords;
  if (program === undefined || program.dynamic || !args.some(({ dynamic }) => dynamic) || !(programSource.kind === "inline" || READ_WHOLE.has(commandName))) return [];
  return [effectiveWords.map(({ value, dynamic }) => dynamic ? quoteDynamicWord(value) : spellArgument(value)).join(" ")];
}

function quoteDynamicWord(value: string): string {
  const escaped = value.replace(/["\\]/gu, String.raw`\$&`);
  return `"${escaped}"`;
}

export function variableTexts(segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[]): (text: string) => readonly string[] {
  const values = assignedValues(segments, idleWords, "path");
  return (text) => unique(otherTexts(text, values).filter((found) => !found.includes("\n")).map(withUnreadAsName));
}

// A part that stays unread stands for one unknown name, so a `..` or a slash in its text is no part of the path.
function withUnreadAsName(text: string): string {
  let named = "";
  for (let at = 0; at < text.length;) {
    const end = unreadEnd(text, at);
    named += end === undefined ? text[at] ?? "" : UNREAD_NAME;
    at = end ?? at + 1;
  }
  return named.startsWith(`${UNREAD_NAME}/`) ? UNREAD_NAME + posix.normalize(named.slice(UNREAD_NAME.length)) : named;
}

function unreadEnd(text: string, start: number): number | undefined {
  if (text[start] === "`") return (text.indexOf("`", start + 1) + 1) || text.length;
  if (text[start] !== "$") return undefined;
  const open = text[start + 1];
  if (open !== "(" && open !== "{") return start + 1 + (/^(?:[A-Za-z_]\w*|[\d@*#?!$-])?/u.exec(text.slice(start + 1))?.[0].length ?? 0);
  const close = open === "(" ? ")" : "}";
  let depth = 0;
  for (let at = start + 1; at < text.length; at += 1) {
    if (text[at] === open) depth += 1;
    if (text[at] === close) depth -= 1;
    if (depth === 0) return at + 1;
  }
  return text.length;
}

function templatesOf({ commandName, effectiveWords, programSource, invocation }: ExecutableCommandSegment): readonly string[] {
  const [program, ...args] = effectiveWords;
  if (program?.dynamic) return [program.value];
  if (commandName === "eval") return args.some(({ dynamic }) => dynamic) ? [args.map(({ value }) => value).join(" ")] : [];
  if (programSource.kind === "shell") return programSource.word.dynamic ? [programSource.word.value] : [];
  const fed = programSource.kind === "stdin" && programSource.shell ? invocation.redirects.filter(({ operator, target }) => operator.endsWith("<<<") && target.dynamic) : [];
  return fed.map(({ target }) => target.value);
}

function spelled(word: ShellWord, values: Values): string {
  if (!word.dynamic) return spellArgument(word.value);
  const found = filled(word.value, values);
  const [text = word.value] = found.length === 1 ? found : [];
  return PLAIN.test(text) ? text : spellArgument(text);
}

function assignedValues(segments: readonly ExecutableCommandSegment[], idleWords: readonly ShellWord[], use: Values["use"]): Values {
  const raw = new Map<string, string[]>();
  const add = (name: string, value: string) => {
    const known = raw.get(name) ?? [];
    if (known.length < MAX_VALUES && !known.includes(value)) raw.set(name, [...known, value]);
  };
  const assign = ({ value }: ShellWord) => {
    const [, name, adds, text = ""] = ASSIGNMENT.exec(value) ?? [];
    if (!name) return;
    const starts = adds ? raw.get(name) ?? [""] : [""];
    for (const start of starts) add(name, start + text);
  };
  for (const word of idleWords) assign(word);
  for (const [name, list] of loopsOf(idleWords)) {
    for (const { value } of loopValues(list, use)) add(name, value);
  }
  for (const segment of segments) {
    for (const word of assignmentWords(segment)) assign(word);
    const list = assignedList(segment.invocation.words);
    if (list !== undefined) add(...list);
    for (const binding of readAssignments(segment)) add(...binding);
  }
  const known = new Map<string, readonly string[]>();
  for (const name of raw.keys()) valuesOf(name, raw, known, use);
  return { of: known, use };
}

function loopValues(list: readonly ShellWord[], use: Values["use"]): readonly ShellWord[] {
  if (use !== "path") return list;
  const end = list.findIndex(({ value }) => value === "case" || ASSIGNMENT.test(value));
  return end < 0 ? list : list.slice(0, end);
}

function assignmentWords({ commandName = "", effectiveWords, invocation: { words } }: ExecutableCommandSegment): readonly ShellWord[] {
  if (SETTERS.has(commandName) || effectiveWords[0] === undefined) return words;
  return words.slice(0, words.indexOf(effectiveWords[0]) + 1);
}

function assignedList(words: readonly ShellWord[]): readonly [string, string] | undefined {
  for (const [index, word] of words.entries()) {
    if (word.value !== "(") continue;
    const name = ASSIGNMENT.exec(words[index - 1]?.value ?? "")?.[1];
    if (name === undefined) continue;
    const items = words.slice(index + 1).map(({ value, dynamic }) => dynamic ? value : spellArgument(value));
    return [name, items.join(" ")];
  }
  return undefined;
}

function readAssignments(segment: ExecutableCommandSegment): readonly (readonly [string, string])[] {
  if (segment.commandName !== "read") return [];
  const input = segment.invocation.redirects.find(({ operator }) => operator === "<<<");
  if (input === undefined) return [];
  return segment.effectiveWords.slice(1).filter(({ value }) => !value.startsWith("-")).map(({ value }) => [value, input.target.value]);
}

function valuesOf(name: string, raw: ReadonlyMap<string, readonly string[]>, values: Map<string, readonly string[]>, use: Values["use"]): readonly string[] {
  const known = values.get(name);
  if (known) return known;
  values.set(name, []);
  const found = unique((raw.get(name) ?? []).flatMap((text) => filled(text, { of: values, use }, (other) => valuesOf(other, raw, values, use))));
  values.set(name, found);
  return found;
}

const unique = (texts: readonly string[]): readonly string[] => [...new Set(texts)].filter((text) => text.length <= MAX_LENGTH).slice(0, MAX_VALUES);

function filled(text: string, values: Values, read: (name: string) => readonly string[] = (name) => values.of.get(name) ?? []): readonly string[] {
  if (text.length > MAX_LENGTH) return [];
  let found: readonly string[] = [""];
  let end = 0;
  const append = (parts: readonly string[]) => { found = unique(found.flatMap((start) => parts.map((part) => start + part))); };
  for (const match of text.matchAll(EXPANSION_MARKER)) {
    if (match.index < end) continue;
    const expansion = readExpansion(text, match.index);
    if (!expansion) continue;
    append([text.slice(end, match.index)]);
    const known = expansionValues(expansion, (part) => filled(part, values, read), read);
    end = expansion.end;
    // `$DIR/out` with an empty `DIR` would name a folder at the root of the disk. A script tests such a value before it uses it.
    const isRoot = values.use === "path" && text[end] === "/" && !/[^\s"'=:]$/u.test(text.slice(0, match.index));
    const usable = isRoot ? known.filter((value) => value !== "") : known;
    append(usable.length > 0 ? usable : [text.slice(match.index, end)]);
  }
  append([text.slice(end)]);
  return found;
}

interface Expansion {
  readonly end: number;
  readonly name?: string;
  readonly operator?: string;
  readonly other?: string;
  readonly inner?: string;
}

function readExpansion(text: string, start: number): Expansion | undefined {
  if (text.startsWith("${", start)) {
    BRACED_NAME.lastIndex = start;
    const head = BRACED_NAME.exec(text);
    if (head === null) return undefined;
    BRACED_END.lastIndex = BRACED_NAME.lastIndex;
    const tail = BRACED_END.exec(text);
    return tail ? { name: head[1], operator: tail[1], other: tail[2], end: BRACED_END.lastIndex } : undefined;
  }
  if (text[start] === "`" || text.startsWith("$(", start)) {
    const command = text[start] === "`" ? BACKTICK_COMMAND : DOLLAR_COMMAND;
    command.lastIndex = start;
    const inner = command.exec(text);
    return inner ? { inner: inner[1], end: command.lastIndex } : undefined;
  }
  PLAIN_EXPANSION.lastIndex = start;
  const plain = PLAIN_EXPANSION.exec(text);
  return plain ? { name: plain[1], end: PLAIN_EXPANSION.lastIndex } : undefined;
}

function expansionValues({ name, operator, other = "", inner }: Expansion, fill: (text: string) => readonly string[], read: (name: string) => readonly string[]): readonly string[] {
  if (inner !== undefined) return printedText(inner).flatMap(fill);
  if (operator === "+") return fill(other);
  const known = read(name ?? "");
  return operator === undefined ? known : unique([...known, ...fill(other)]);
}

function printedText(command: string): readonly string[] {
  if (/[|;&<>\n]/u.test(command)) return [];
  const [name = "", ...rest] = command.trim().split(/\s+/u).map((word) => word.replaceAll(/["']/gu, ""));
  const args = rest.filter((word) => !word.startsWith("-"));
  if (name === "echo") return [args.join(" ")];
  if (name === "printf") return [args.filter((word) => !word.includes("%")).join(" ")];
  return name === "which" || ((name === "command" || name === "type") && rest.length > args.length) ? args.slice(0, 1) : [];
}
