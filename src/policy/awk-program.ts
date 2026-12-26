export interface AwkEffects {
  readonly commands: readonly string[];
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly includes: readonly string[];
  readonly unknown?: string;
}

export interface AwkCall {
  readonly programs: readonly string[];
  readonly files: readonly string[];
  readonly unread?: string;
}

export const AWK_COMPUTED_COMMAND = "This awk program runs a command that it puts together, so GuardMe cannot read the command. Give the command as one text in quotes, or run it outside awk.";
export const AWK_COMPUTED_FILE = "This awk program opens a file whose name it puts together, so GuardMe cannot check the file. Name the file as one text in quotes, or give it as an input file.";
export const AWK_OWN_INPUT = "This awk program changes its own list of input files (ARGV), so GuardMe cannot check which files it reads. Give the files as arguments.";
export const AWK_UNREAD_CODE = "This awk call loads code or writes a file through an option that GuardMe does not read.";
export const AWK_UNREADABLE = "GuardMe cannot read this awk program to its end.";
export const AWK_SHELL_VALUE = "A value of the shell is part of this awk program, so GuardMe cannot read the program. Pass the value with '-v name=value'.";

type Token =
  | { readonly kind: "string"; readonly text: string }
  | { readonly kind: "name" | "op"; readonly text: string }
  | { readonly kind: "number" | "regex" | "end"; readonly text: "" };

const OPERATORS = ["**=", "|&", "||", "&&", ">>", ">=", "<=", "==", "!=", "!~", "++", "--", "+=", "-=", "*=", "/=", "%=", "^=", "**", "::"] as const;
const BEFORE_AN_OPERAND: ReadonlySet<string> = new Set(["print", "printf", "return", "case", "in", "do", "else", "getline", "delete", "exit"]);
const ESCAPES: Readonly<Record<string, string>> = { n: "\n", t: "\t", r: "\r", "\\": "\\", '"': '"', "/": "/", a: "\u0007", b: "\b", f: "\f", v: "\v" };

function startsRegex(previous: Token | undefined): boolean {
  if (!previous || previous.kind === "end") return true;
  if (previous.kind === "name") return BEFORE_AN_OPERAND.has(previous.text);
  return previous.kind === "op" && ![")", "]", "++", "--"].includes(previous.text);
}

function readTokens(program: string): readonly Token[] | undefined {
  const tokens: Token[] = [];
  let index = 0;
  while (index < program.length) {
    const char = program[index] ?? "";
    const rest = program.slice(index);
    if (char === "\\" && /^\\\r?\n/u.test(rest)) index += rest.startsWith("\\\r") ? 3 : 2;
    else if (char === " " || char === "\t" || char === "\r") index += 1;
    else if (char === "#") {
      const end = program.indexOf("\n", index);
      index = end === -1 ? program.length : end;
    } else if (char === "\n" || char === ";") {
      tokens.push({ kind: "end", text: "" });
      index += 1;
    } else if (char === '"') {
      const end = endOfString(program, index);
      if (end === undefined) return undefined;
      tokens.push({ kind: "string", text: program.slice(index + 1, end).replace(/\\([\s\S])/gu, (_whole, next: string) => ESCAPES[next] ?? `\\${next}`) });
      index = end + 1;
    } else if (char === "/" && startsRegex(tokens.at(-1))) {
      const end = endOfRegex(program, index);
      if (end === undefined) return undefined;
      tokens.push({ kind: "regex", text: "" });
      index = end + 1;
    } else {
      const name = /^[A-Za-z_]\w*/u.exec(rest)?.[0];
      const number = name ? undefined :
        /^0[xX][0-9a-fA-F]+/u.exec(rest)?.[0] ?? /^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/u.exec(rest)?.[0];
      const operator = OPERATORS.find((candidate) => rest.startsWith(candidate)) ?? char;
      if (name) tokens.push({ kind: "name", text: name });
      else if (number) tokens.push({ kind: "number", text: "" });
      else tokens.push({ kind: "op", text: operator });
      index += (name ?? number ?? operator).length;
    }
  }
  return tokens;
}

function endOfString(program: string, start: number): number | undefined {
  for (let index = start + 1; index < program.length; index += 1) {
    const char = program[index];
    if (char === "\\") index += 1;
    else if (char === '"') return index;
    else if (char === "\n") return undefined;
  }
  return undefined;
}

function endOfRegex(program: string, start: number): number | undefined {
  let inSet = false;
  for (let index = start + 1; index < program.length; index += 1) {
    const char = program[index];
    if (char === "\\") index += 1;
    else if (char === "\n") return undefined;
    else if (char === "[") inSet = true;
    else if (char === "]") inSet = false;
    else if (char === "/" && !inSet) return index;
  }
  return undefined;
}

const isOp = (token: Token | undefined, ...texts: readonly string[]) => token?.kind === "op" && texts.includes(token.text);
const isName = (token: Token | undefined, ...texts: readonly string[]) => token?.kind === "name" && texts.includes(token.text);
const OPENERS: Readonly<Record<string, string>> = { "(": ")", "[": "]", "{": "}" };

function closeOf(tokens: readonly Token[], open: number): number {
  const opener = tokens[open]?.text ?? "";
  let depth = 0;
  for (let index = open; index < tokens.length; index += 1) {
    if (isOp(tokens[index], opener)) depth += 1;
    else if (isOp(tokens[index], OPENERS[opener] ?? "") && (depth -= 1) === 0) return index;
  }
  return tokens.length;
}

function openOf(tokens: readonly Token[], close: number): number {
  let depth = 0;
  for (let index = close; index >= 0; index -= 1) {
    if (isOp(tokens[index], ")")) depth += 1;
    else if (isOp(tokens[index], "(") && (depth -= 1) === 0) return index;
  }
  return -1;
}

function callOf(tokens: readonly Token[], index: number): number {
  let depth = 0;
  for (let at = index - 1; at >= 0; at -= 1) {
    if (isOp(tokens[at], ")")) depth += 1;
    else if (isOp(tokens[at], "(") && (depth -= 1) < 0) return at;
  }
  return -1;
}

function literalText(tokens: readonly Token[]): string | undefined {
  const parts = tokens.filter((token) => !isOp(token, "(", ")"));
  const opened = tokens.filter((token) => isOp(token, "(")).length;
  if (parts.length === 0 || opened !== tokens.length - parts.length - opened) return undefined;
  return parts.every(({ kind }) => kind === "string") ? parts.map(({ text }) => text).join("") : undefined;
}

const startsOperand = (token: Token | undefined) => token !== undefined &&
  (token.kind === "string" || token.kind === "number" || token.kind === "name" || token.kind === "regex" || isOp(token, "(", "$"));
const endsOperand = (token: Token | undefined) => token !== undefined &&
  (token.kind === "string" || token.kind === "number" || token.kind === "name" || token.kind === "regex" || isOp(token, ")", "]"));

function textAfter(tokens: readonly Token[], start: number): string | undefined {
  const end = isOp(tokens[start], "(") ? closeOf(tokens, start) + 1 : start + 1;
  return startsOperand(tokens[end]) ? undefined : literalText(tokens.slice(start, end));
}

function textBefore(tokens: readonly Token[], end: number): string | undefined {
  let start = isOp(tokens[end - 1], ")") ? openOf(tokens, end - 1) : end - 1;
  while (start > 0 && tokens[start]?.kind === "string" && tokens[start - 1]?.kind === "string") start -= 1;
  return start < 0 || endsOperand(tokens[start - 1]) ? undefined : literalText(tokens.slice(start, end));
}

function afterTarget(tokens: readonly Token[], start: number): number {
  if (tokens[start]?.kind === "name" && !isName(tokens[start], "getline")) return isOp(tokens[start + 1], "[") ? closeOf(tokens, start + 1) + 1 : start + 1;
  if (!isOp(tokens[start], "$")) return start;
  const operand = start + 1;
  if (isOp(tokens[operand], "(")) return closeOf(tokens, operand) + 1;
  return isOp(tokens[operand], "$") ? afterTarget(tokens, operand) : operand + 1;
}

const ASSIGNMENTS = ["=", "+=", "-=", "*=", "/=", "%=", "^=", "**=", "++", "--"];
const NO_FILE: ReadonlySet<string> = new Set(["", "-", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/null", "/dev/tty"]);
const isFile = (name: string) => !NO_FILE.has(name) && !/^\/dev\/fd\/\d+$/u.test(name);

export function readAwkProgram(program: string): AwkEffects {
  const tokens = readTokens(program);
  if (!tokens) return { commands: [], reads: [], writes: [], includes: [], unknown: AWK_UNREADABLE };
  const commands: string[] = [];
  const reads: string[] = [];
  const writes: string[] = [];
  const includes: string[] = [];
  let unknown: string | undefined;
  const found = (into: string[], text: string | undefined, reason: string) => {
    if (text === undefined) unknown ??= reason;
    else into.push(text);
  };
  for (const [index, token] of tokens.entries()) {
    const next = tokens[index + 1];
    if (isName(token, "system") && isOp(next, "(")) found(commands, literalText(tokens.slice(index + 2, closeOf(tokens, index + 1))), AWK_COMPUTED_COMMAND);
    else if (isOp(token, "|", "|&")) found(commands, isName(next, "getline") ? textBefore(tokens, index) : textAfter(tokens, index + 1), AWK_COMPUTED_COMMAND);
    else if (isName(token, "getline")) {
      const redirect = afterTarget(tokens, index + 1);
      if (isOp(tokens[redirect], "<")) found(reads, textAfter(tokens, redirect + 1), AWK_COMPUTED_FILE);
    } else if (isName(token, "print", "printf")) {
      const redirect = outputRedirect(tokens, index + 1);
      if (redirect !== undefined) found(writes, textAfter(tokens, redirect + 1), AWK_COMPUTED_FILE);
    } else if (isName(token, "ARGV", "ARGC")) {
      const after = isOp(next, "[") ? closeOf(tokens, index + 1) + 1 : index + 1;
      const changed = isOp(tokens[after], ...ASSIGNMENTS) || isOp(tokens[index - 1], "++", "--") || isName(tokens[index - 1], "delete", "getline");
      if (changed || isName(tokens[callOf(tokens, index) - 1], "split")) unknown ??= AWK_OWN_INPUT;
    } else if (isOp(token, "@")) {
      if (isName(next, "include") && tokens[index + 2]?.kind === "string") includes.push(tokens[index + 2]?.text ?? "");
      else if (!isName(next, "namespace") && next?.kind !== "regex") unknown ??= AWK_UNREAD_CODE;
    }
  }
  return {
    commands: commands.filter((text) => text.trim() !== ""), reads: reads.filter(isFile), writes: writes.filter(isFile), includes,
    ...(unknown === undefined ? {} : { unknown }),
  };
}

function outputRedirect(tokens: readonly Token[], start: number): number | undefined {
  let depth = 0;
  for (let index = start; index < tokens.length; index += 1) {
    const token = tokens[index];
    if (isOp(token, "(", "[")) depth += 1;
    else if (isOp(token, ")", "]")) depth -= 1;
    if (depth < 0 || token?.kind === "end" || isOp(token, "}", "|", "|&")) return undefined;
    if (depth === 0 && isOp(token, ">", ">>")) return index;
  }
  return undefined;
}

const VALUE_OPTIONS: ReadonlySet<string> = new Set(["-F", "-v", "-W", "--field-separator", "--assign"]);
const FILE_OPTIONS: ReadonlySet<string> = new Set(["-f", "--file", "-E", "--exec"]);
const SOURCE_OPTIONS: ReadonlySet<string> = new Set(["-e", "--source"]);
const UNREAD_OPTION = /^(?:-[ilDdop]|--(?:include|load|debug|dump-variables|profile|pretty-print)(?:=|$))/u;

export function readAwkCall(args: readonly string[]): AwkCall {
  const programs: string[] = [];
  const files: string[] = [];
  let unread: string | undefined;
  let index = 0;
  for (; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    const [option = "", attached] = arg.startsWith("--") ? arg.split(/=(.*)/su) : [arg];
    if (arg === "--") {
      index += 1;
      break;
    }
    if (!arg.startsWith("-") || arg === "-") break;
    const destination = FILE_OPTIONS.has(option) ? files : undefined;
    const source = destination ?? (SOURCE_OPTIONS.has(option) ? programs : undefined);
    if (source) {
      if (attached === undefined) index += 1;
      source.push(attached ?? args[index] ?? "");
    } else if (/^-f./u.test(arg)) files.push(arg.slice(2));
    else if (VALUE_OPTIONS.has(option)) index += attached === undefined ? 1 : 0;
    else if (UNREAD_OPTION.test(arg)) unread ??= AWK_UNREAD_CODE;
    if (option === "-E" || option === "--exec") {
      index += 1;
      break;
    }
  }
  if (programs.length === 0 && files.length === 0 && args[index] !== undefined) programs.push(args[index] ?? "");
  return { programs, files, ...(unread === undefined ? {} : { unread }) };
}

export function readAwkPrograms(args: readonly string[]): AwkEffects {
  const { programs, files, unread } = readAwkCall(args);
  const each = programs.map(readAwkProgram);
  const unknown = unread ?? each.find((effects) => effects.unknown !== undefined)?.unknown;
  return {
    commands: each.flatMap(({ commands }) => commands), reads: each.flatMap(({ reads }) => reads), writes: each.flatMap(({ writes }) => writes),
    includes: [...files, ...each.flatMap(({ includes }) => includes)], ...(unknown === undefined ? {} : { unknown }),
  };
}
