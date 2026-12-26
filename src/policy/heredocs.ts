import { basename } from "node:path";

import { readRedirectOperator } from "./shell-words.ts";

export interface PreparedHeredocs {
  readonly command: string;
  readonly error?: string;
  readonly doubt?: string;
  readonly ranges?: readonly { readonly start: number; readonly end: number }[];
  readonly bodies?: readonly { readonly start: number; readonly end: number }[];
}

export interface HeredocInput {
  readonly start: number;
  readonly markerStart: number;
  readonly end: number;
  readonly marker: string;
  readonly text: string;
  readonly expands?: true;
}

interface Heredoc extends Omit<HeredocInput, "text" | "expands"> {
  readonly stripTabs: boolean;
  readonly expands: boolean;
  readonly consumer: string;
}

interface Replacement {
  readonly start: number;
  readonly end: number;
  readonly text: string;
}

interface HeredocScan {
  index: number;
  commandStart: number;
  lineStart: number;
  ranges: { start: number; end: number }[];
  bodies: { start: number; end: number }[];
  quote?: "'" | '"';
  escaped: boolean;
  complexLine: boolean;
  openGroup: boolean;
  unsafeRouting: boolean;
  pending: Heredoc[];
  replacements: Replacement[];
  documents: HeredocInput[];
  error?: string;
  doubt?: string;
}

interface QuotedDelimiterScan {
  index: number;
  marker: string;
  quoted: boolean;
  quote?: "'" | '"';
  done: boolean;
  invalid: boolean;
}

const STDIN_CODE_OPTIONS: Readonly<Record<string, string>> = {
  node: "--eval", python: "-c", python2: "-c", python3: "-c", ruby: "-e", perl: "-e", php: "-r",
  bash: "-c", sh: "-c", zsh: "-c",
};
const DATA_CONSUMERS = new Set(["cat", "gh", "wc"]);
const ROUTING_DOUBT = "Heredocs combined with pipelines, substitutions or compound routing cannot be inspected safely.";
const CONSUMER_DOUBT = "Heredoc stdin consumer or argument routing cannot be inspected safely.";
const EXPANSION_DOUBT = "Unquoted or unsupported heredoc delimiters cannot be inspected safely; use a literal quoted delimiter.";

export function prepareShellHeredocs(command: string, onDocument?: (doc: HeredocInput) => void): PreparedHeredocs {
  if (!command.includes("<<")) {
    return { command };
  }
  const state: HeredocScan = { index: 0, commandStart: 0, lineStart: 0, ranges: [], bodies: [], escaped: false, complexLine: false, openGroup: false, unsafeRouting: false, pending: [], replacements: [], documents: [] };
  while (state.index < command.length && !state.error) {
    advanceHeredocScan(command, state);
  }
  if (state.pending.length > 0 && !state.error) {
    state.error = "Heredoc has no body or closing delimiter.";
  }
  if (state.error) {
    return { command, error: state.error };
  }
  let prepared = command;
  for (const replacement of [...state.replacements].sort((a, b) => b.start - a.start)) {
    prepared = prepared.slice(0, replacement.start) + replacement.text + prepared.slice(replacement.end);
  }
  for (const document of state.documents) onDocument?.(document);
  return { command: prepared, ranges: state.ranges, bodies: state.bodies, ...(state.doubt === undefined ? {} : { doubt: state.doubt }) };
}

function advanceHeredocScan(command: string, state: HeredocScan): void {
  const char = command[state.index] ?? "";
  if (state.escaped) {
    state.escaped = false;
    state.index += 1;
    return;
  }
  if (char === "\\" && state.quote !== "'") {
    state.escaped = true;
    state.index += 1;
    return;
  }
  if (char === state.quote) {
    state.quote = undefined;
  } else if (!state.quote && (char === "'" || char === '"')) {
    state.quote = char;
  } else if (!state.quote) {
    advanceUnquotedHeredocScan(command, state, char);
    return;
  }
  state.index += 1;
}

function advanceUnquotedHeredocScan(command: string, state: HeredocScan, char: string): void {
  if (char === "#" && (state.index === 0 || /[\s;|&]/u.test(command[state.index - 1] ?? ""))) {
    const newline = command.indexOf("\n", state.index);
    state.index = newline < 0 ? command.length : newline;
    return;
  }
  if (char === "\n") {
    consumeHeredocBodies(command, state);
    state.commandStart = state.index;
    state.lineStart = state.index;
    state.complexLine = false;
    state.openGroup = false;
    state.unsafeRouting = false;
    return;
  }
  if (char === "<" && command[state.index + 1] === "<") {
    if (command[state.index + 2] === "<") {
      state.index += 3;
    } else {
      consumeHeredocHeader(command, state);
    }
    return;
  }
  if ((char === "&" || char === "|") && command[state.index + 1] === char && state.pending.length === 0) {
    state.commandStart = state.index + 2;
    state.index += 2;
    state.complexLine = false;
    return;
  }
  noteHeredocGroup(state, char);
  if (char === ";") {
    state.commandStart = state.index + 1;
    if (state.pending.length === 0) state.complexLine = false;
  }
  state.index += 1;
}

function noteHeredocGroup(state: HeredocScan, char: string): void {
  if (char === "(" && state.pending.length === 0) {
    state.openGroup = true;
    state.commandStart = state.index + 1;
  } else if ("|&()`".includes(char)) {
    state.complexLine = true;
    state.unsafeRouting ||= state.pending.some(isDataHeredoc) || (char === ")" && state.openGroup && state.pending.length > 0);
  }
}

function isDataHeredoc(heredoc: Heredoc): boolean {
  return !Object.hasOwn(STDIN_CODE_OPTIONS, heredoc.consumer);
}

function consumeHeredocHeader(command: string, state: HeredocScan): void {
  const operator = state.index;
  state.unsafeRouting ||= state.complexLine;
  const before = command.slice(state.commandStart, operator);
  const descriptor = /(?:^|\s)(\d+|\{[a-zA-Z_]\w*\})$/u.exec(before)?.[1];
  const start = operator - (descriptor?.length ?? 0);
  const parsedOperator = readRedirectOperator(command, start);
  if (!parsedOperator || "error" in parsedOperator) {
    state.error = "Unsupported heredoc operator or descriptor; only stdin (fd 0) is supported.";
    return;
  }
  const stripTabs = parsedOperator.token.endsWith("-");
  let markerStart = parsedOperator.nextIndex;
  while (/[\t ]/u.test(command[markerStart] ?? "")) markerStart += 1;
  const delimiter = readQuotedDelimiter(command, markerStart);
  if (!delimiter) {
    state.error = EXPANSION_DOUBT;
    return;
  }
  const prefix = startedCommand(command.slice(state.commandStart, start));
  const consumer = basename(prefix.split(/\s/u)[0] ?? "").toLowerCase();
  const isKnown = (Object.hasOwn(STDIN_CODE_OPTIONS, consumer) || DATA_CONSUMERS.has(consumer)) && !/(?:^|\s)--(?:\s|$)/u.test(prefix);
  if (!isKnown) state.doubt ??= CONSUMER_DOUBT;
  state.pending.push({ marker: delimiter.marker, stripTabs, expands: !delimiter.quoted, start, markerStart, end: delimiter.end, consumer: isKnown ? consumer : "" });
  state.index = delimiter.end;
}

const LEADING_ASSIGNMENT = /^[A-Za-z_]\w*=(?:"[^"]*"|'[^']*'|[^\s"'])*\s+/u;

const SHELL_WORD_BEFORE_COMMAND = /^(?:(?:if|then|elif|else|while|until|do|time|\{|!)\s+)+/u;

function startedCommand(text: string): string {
  return stripLeadingAssignments(text.trim().replace(SHELL_WORD_BEFORE_COMMAND, ""));
}

function stripLeadingAssignments(prefix: string): string {
  let remaining = prefix.replace(/^env\s+(?:(?:-i|--ignore-environment|-u\s*\w+|--unset=\w+)\s+)*/u, "");
  let consumed = false;
  let match = LEADING_ASSIGNMENT.exec(remaining);
  while (match) {
    consumed = true;
    remaining = remaining.slice(match[0].length);
    match = LEADING_ASSIGNMENT.exec(remaining);
  }
  return consumed ? remaining : prefix;
}

function readQuotedDelimiter(command: string, start: number): { readonly marker: string; readonly end: number; readonly quoted: boolean } | undefined {
  const state: QuotedDelimiterScan = { index: start, marker: "", quoted: false, done: false, invalid: false };
  while (state.index < command.length && !state.done && !state.invalid) {
    advanceQuotedDelimiter(command, state);
  }
  return (state.quoted || state.marker !== "") && !state.quote && !state.invalid ? { marker: state.marker, end: state.index, quoted: state.quoted } : undefined;
}

function advanceQuotedDelimiter(command: string, state: QuotedDelimiterScan): void {
  const char = command[state.index] ?? "";
  if (char === "\n" || char === "\r") {
    state.done = true;
    state.invalid = Boolean(state.quote);
    return;
  }
  if (char === state.quote) {
    state.quote = undefined;
    state.index += 1;
    return;
  }
  if (!state.quote && (char === "'" || char === '"')) {
    state.quote = char;
    state.quoted = true;
    state.index += 1;
    return;
  }
  if (char === "\\" && state.quote !== "'") {
    consumeDelimiterEscape(command, state);
    return;
  }
  if (!state.quote && /[\s;|&<>()]/u.test(char)) {
    state.done = true;
    return;
  }
  if (!state.quote && "[]{}$`".includes(char)) state.invalid = true;
  state.marker += char;
  state.index += 1;
}

function consumeDelimiterEscape(command: string, state: QuotedDelimiterScan): void {
  const next = command[state.index + 1];
  if (!next || /\s/u.test(next) || (state.quote === '"' && !'\\$`"'.includes(next))) {
    state.invalid = true;
    return;
  }
  state.marker += next;
  state.quoted = true;
  state.index += 2;
}

function consumeHeredocBodies(command: string, state: HeredocScan): void {
  const start = state.index + 1;
  state.index = start;
  if (state.pending.length === 0) return;
  if (state.unsafeRouting) state.doubt ??= ROUTING_DOUBT;
  for (const heredoc of state.pending) {
    const body = readHeredocBody(command, state.index, heredoc);
    if (!body) {
      state.error = `Heredoc closing delimiter '${heredoc.marker}' was not found.`;
      return;
    }
    addHeredocDocument(state, heredoc, body.text);
    state.index = body.end;
  }
  state.replacements.push({ start, end: state.index, text: "" });
  state.ranges.push({ start: state.lineStart, end: state.index });
  state.bodies.push({ start, end: state.index });
  state.pending = [];
}

function addHeredocDocument(state: HeredocScan, heredoc: Heredoc, body: string): void {
  const option = Object.hasOwn(STDIN_CODE_OPTIONS, heredoc.consumer) ? STDIN_CODE_OPTIONS[heredoc.consumer] : undefined;
  const { start, markerStart, end, marker } = heredoc;
  const text = heredoc.expands ? withoutHeredocEscapes(body) : body;
  const expansion = option ? /(?<!\\)[$`]/u : /(?<!\\)(?:\$\(|`)/u;
  if (heredoc.expands && expansion.test(body)) state.doubt ??= EXPANSION_DOUBT;
  state.documents.push({ start, markerStart, end, marker, text, ...(heredoc.expands ? { expands: true } : {}) });
  state.replacements.push({ start, end, text: option ? ` ${option} ${quoteLiteralShellWord(text.slice(0, -1))} ` : " " });
}

function readHeredocBody(command: string, start: number, heredoc: Heredoc): { readonly text: string; readonly end: number } | undefined {
  const lines: string[] = [];
  let index = start;
  while (index < command.length) {
    const newline = command.indexOf("\n", index);
    const end = newline < 0 ? command.length : newline;
    const rawLine = command.slice(index, end);
    const line = heredoc.stripTabs ? rawLine.replace(/^\t+/u, "") : rawLine;
    if (line === heredoc.marker) {
      return { text: lines.join(""), end: newline < 0 ? end : end + 1 };
    }
    lines.push(line + (newline < 0 ? "" : "\n"));
    index = end + 1;
  }
  return undefined;
}

function withoutHeredocEscapes(text: string): string {
  return text.replace(/\\([$`\\])/gu, "$1").replaceAll("\\\n", "");
}

function quoteLiteralShellWord(value: string): string {
  const escaped = value.replaceAll("'", String.raw`'\''`);
  return `'${escaped}'`;
}
