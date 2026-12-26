export interface AwkEffects {
  readonly commands: readonly string[];
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly includes: readonly string[];
}

export interface AwkCall {
  readonly programs: readonly string[];
  readonly files: readonly string[];
}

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
    const afterSpace = afterAwkSpace(program, index, char);
    if (afterSpace !== index) {
      index = afterSpace;
      continue;
    }
    if (char === "\n" || char === ";") {
      tokens.push({ kind: "end", text: "" });
      index += 1;
    } else if (char === '"' || (char === "/" && startsRegex(tokens.at(-1)))) {
      const quoted = quotedToken(program, index, char);
      if (!quoted) return undefined;
      tokens.push(quoted.token);
      index = quoted.end + 1;
    } else {
      const { token, length } = simpleToken(program.slice(index), char);
      tokens.push(token);
      index += length;
    }
  }
  return tokens;
}

function afterAwkSpace(program: string, index: number, char: string): number {
  if (char === " " || char === "\t" || char === "\r") return index + 1;
  if (program.startsWith("\\\n", index)) return index + 2;
  if (program.startsWith("\\\r\n", index)) return index + 3;
  if (char !== "#") return index;
  const end = program.indexOf("\n", index);
  return end < 0 ? program.length : end;
}

function simpleToken(rest: string, char: string): { token: Token; length: number } {
  const name = /^[A-Za-z_]\w*/u.exec(rest)?.[0];
  if (name) return { token: { kind: "name", text: name }, length: name.length };
  const number = /^0[xX][0-9a-fA-F]+/u.exec(rest)?.[0] ?? /^(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?/u.exec(rest)?.[0];
  if (number) return { token: { kind: "number", text: "" }, length: number.length };
  const operator = OPERATORS.find((candidate) => rest.startsWith(candidate)) ?? char;
  return { token: { kind: "op", text: operator }, length: operator.length };
}

function quotedToken(program: string, index: number, char: string): { token: Token; end: number } | undefined {
  const end = char === '"' ? endOfString(program, index) : endOfRegex(program, index);
  if (end === undefined) return undefined;
  if (char === "/") return { token: { kind: "regex", text: "" }, end };
  const text = program.slice(index + 1, end).replace(/\\([\s\S])/gu, (_whole, next: string) => ESCAPES[next] ?? `\\${next}`);
  return { token: { kind: "string", text }, end };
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

const NO_FILE: ReadonlySet<string> = new Set(["", "-", "/dev/stdin", "/dev/stdout", "/dev/stderr", "/dev/null", "/dev/tty"]);
const isFile = (name: string) => !NO_FILE.has(name) && !/^\/dev\/fd\/\d+$/u.test(name);

export function readAwkProgram(program: string): AwkEffects {
  const tokens = readTokens(program);
  if (!tokens) return { commands: [], reads: [], writes: [], includes: [] };
  const commands: string[] = [];
  const reads: string[] = [];
  const writes: string[] = [];
  const includes: string[] = [];
  const found = (into: string[], text: string | undefined) => {
    if (text !== undefined) into.push(text);
  };
  for (const [index, token] of tokens.entries()) {
    const next = tokens[index + 1];
    if (isName(token, "system") && isOp(next, "(")) found(commands, literalText(tokens.slice(index + 2, closeOf(tokens, index + 1))));
    else if (isOp(token, "|", "|&")) found(commands, isName(next, "getline") ? textBefore(tokens, index) : textAfter(tokens, index + 1));
    else if (isName(token, "getline")) found(reads, inputFile(tokens, index + 1));
    else if (isName(token, "print", "printf")) found(writes, outputFile(tokens, index + 1));
    else if (isOp(token, "@") && isName(next, "include") && tokens[index + 2]?.kind === "string") {
      includes.push(tokens[index + 2]?.text ?? "");
    }
  }
  return {
    commands: commands.filter((text) => text.trim() !== ""), reads: reads.filter(isFile), writes: writes.filter(isFile), includes,
  };
}

function inputFile(tokens: readonly Token[], start: number): string | undefined {
  const redirect = afterTarget(tokens, start);
  return isOp(tokens[redirect], "<") ? textAfter(tokens, redirect + 1) : undefined;
}

function outputFile(tokens: readonly Token[], start: number): string | undefined {
  const redirect = outputRedirect(tokens, start);
  return redirect === undefined ? undefined : textAfter(tokens, redirect + 1);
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

export function readAwkCall(args: readonly string[]): AwkCall {
  const programs: string[] = [];
  const files: string[] = [];
  let index = 0;
  for (; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    const [option = "", attached] = arg.startsWith("--") ? arg.split(/=(.*)/su) : [arg];
    if (arg === "--") {
      index += 1;
      break;
    }
    if (!arg.startsWith("-") || arg === "-") break;
    index += readAwkOption(arg, option, attached, args[index + 1], { files, programs });
    if (option === "-E" || option === "--exec") {
      index += 1;
      break;
    }
  }
  if (programs.length === 0 && files.length === 0 && args[index] !== undefined) programs.push(args[index] ?? "");
  return { programs, files };
}

function readAwkOption(arg: string, option: string, attached: string | undefined, next: string | undefined, { files, programs }: { files: string[]; programs: string[] }): number {
  const destination = FILE_OPTIONS.has(option) ? files : undefined;
  const source = destination ?? (SOURCE_OPTIONS.has(option) ? programs : undefined);
  if (source) {
    source.push(attached ?? next ?? "");
    return attached === undefined ? 1 : 0;
  }
  if (/^-f./u.test(arg)) {
    files.push(arg.slice(2));
    return 0;
  }
  return VALUE_OPTIONS.has(option) && attached === undefined ? 1 : 0;
}

export function readAwkPrograms(args: readonly string[]): AwkEffects {
  const { programs, files } = readAwkCall(args);
  const each = programs.map(readAwkProgram);
  return {
    commands: each.flatMap(({ commands }) => commands), reads: each.flatMap(({ reads }) => reads), writes: each.flatMap(({ writes }) => writes),
    includes: [...files, ...each.flatMap(({ includes }) => includes)],
  };
}
