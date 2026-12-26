export interface SedScriptEffects {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly commands: readonly string[];
}

export interface SedWord {
  readonly value: string;
  readonly dynamic: boolean;
  readonly raw?: string;
}

export interface SedCall extends SedScriptEffects {
  readonly inputs: readonly string[];
  readonly files: readonly string[];
  readonly sandbox: boolean;
}

const FIRST_VALUE = 0xe000;
const LAST_VALUE = 0xf8ff;
const valueCode = (character: string | undefined): number => character?.codePointAt(0) ?? 0;
const isValue = (character: string | undefined): boolean => valueCode(character) >= FIRST_VALUE && valueCode(character) <= LAST_VALUE;

const NO_ARGUMENT = new Set(["=", "d", "D", "g", "G", "h", "H", "n", "N", "p", "P", "x", "z", "F"]);
const NUMBER_ARGUMENT = new Set(["q", "Q", "l", "L"]);
const TEXT_ARGUMENT = new Set(["a", "i", "c"]);
const LABEL_ARGUMENT = new Set(["b", "t", "T"]);
const SHOWN_FILES = new Set(["/dev/stdout", "/dev/stderr"]);

export function readSedScript(script: string): SedScriptEffects {
  return new SedReader(script, []).read();
}

class SedReader {
  private at = 0;
  private depth = 0;
  private readonly reads: string[] = [];
  private readonly writes: string[] = [];
  private readonly commands: string[] = [];
  private readonly text: string;
  private readonly values: readonly string[];

  constructor(text: string, values: readonly string[]) {
    this.text = text;
    this.values = values;
  }

  read(): SedScriptEffects {
    this.script();
    const unique = (names: readonly string[]) => [...new Set(names.map((name) => this.restore(name)))];
    return { reads: unique(this.reads), writes: unique(this.writes), commands: unique(this.commands) };
  }

  private restore(text: string): string {
    return [...text].map((character) => isValue(character) ? this.values[valueCode(character) - FIRST_VALUE] ?? character : character).join("");
  }

  private script(): boolean {
    for (;;) {
      this.skip(/[ \t\n;]/u);
      const character = this.text[this.at];
      if (character === undefined) return true;
      if (character === "#") {
        this.restOfLine();
      } else if (character === "}") {
        if (this.depth === 0) return false;
        this.depth -= 1;
        this.at += 1;
      } else if (!this.command()) {
        return false;
      }
    }
  }

  private skip(characters: RegExp): void {
    while (this.at < this.text.length && characters.test(this.text[this.at] ?? "")) this.at += 1;
  }

  private restOfLine(): string {
    const end = this.text.indexOf("\n", this.at);
    const line = this.text.slice(this.at, end < 0 ? this.text.length : end);
    this.at = end < 0 ? this.text.length : end + 1;
    return line;
  }

  private command(): boolean {
    if (!this.addresses()) return false;
    this.skip(/[ \t!]/u);
    const name = this.text[this.at];
    if (name === undefined) return false;
    this.at += 1;
    if (name === "{") {
      this.depth += 1;
      return true;
    }
    if (NO_ARGUMENT.has(name)) return this.ends();
    if (NUMBER_ARGUMENT.has(name)) {
      this.skip(/[ \t]/u);
      this.skip(/\d/u);
      return this.ends();
    }
    if (TEXT_ARGUMENT.has(name)) return this.textArgument();
    if (name === ":" || name === "v" || LABEL_ARGUMENT.has(name)) {
      this.skip(/[^;\n}]/u);
      return true;
    }
    if (name === "r" || name === "R" || name === "w" || name === "W") return this.file(name === "r" || name === "R" ? this.reads : this.writes);
    if (name === "e") {
      this.skip(/[ \t]/u);
      const command = this.restOfLine().trim();
      if (command !== "") this.commands.push(command);
      return true;
    }
    if (name === "s") return this.substitute();
    if (name === "y") return this.transliterate();
    return false;
  }

  private file(names: string[]): boolean {
    this.skip(/[ \t]/u);
    const name = this.restOfLine().trimEnd();
    if (name === "") return false;
    if (!SHOWN_FILES.has(name) && name !== "/dev/stdin") names.push(name);
    return true;
  }

  private textArgument(): boolean {
    for (;;) {
      const line = this.restOfLine();
      let start = line.length;
      while (start > 0 && line[start - 1] === "\\") start -= 1;
      const backslashes = line.length - start;
      if (backslashes % 2 === 0 || this.at >= this.text.length) return true;
    }
  }

  private ends(): boolean {
    this.skip(/[ \t]/u);
    const next = this.text[this.at];
    return next === undefined || next === ";" || next === "\n" || next === "}" || next === "#";
  }

  private addresses(): boolean {
    const first = this.address(false);
    if (first === "bad") return false;
    if (first === "none") return true;
    this.skip(/[ \t]/u);
    if (this.text[this.at] !== ",") return true;
    this.at += 1;
    this.skip(/[ \t]/u);
    return this.address(true) === "found";
  }

  private address(second: boolean): "found" | "none" | "bad" {
    const character = this.text[this.at] ?? "";
    if (/\d/u.test(character) || isValue(character) || (second && (character === "+" || character === "~"))) {
      this.at += 1;
      while (/[\d~]/u.test(this.text[this.at] ?? "") || isValue(this.text[this.at])) this.at += 1;
      return "found";
    }
    if (character === "$") {
      this.at += 1;
      return "found";
    }
    if (character !== "/" && character !== "\\") return "none";
    const delimiter = character === "/" ? "/" : this.text[this.at + 1];
    if (delimiter === undefined || delimiter === "\n" || delimiter === "\\") return "bad";
    this.at += character === "/" ? 1 : 2;
    if (!this.delimited(delimiter, true)) return "bad";
    this.skip(/[IM]/u);
    return "found";
  }

  private delimited(delimiter: string, pattern: boolean): boolean {
    for (; this.at < this.text.length; this.at += 1) {
      const character = this.text[this.at];
      if (character === "\\") {
        this.at += 1;
      } else if (character === "\n") {
        return false;
      } else if (character === delimiter) {
        this.at += 1;
        return true;
      } else if (pattern && character === "[") {
        const end = this.bracketEnd();
        if (end === undefined) return false;
        this.at = end;
      }
    }
    return false;
  }

  private bracketEnd(): number | undefined {
    let index = this.at + 1;
    if (this.text[index] === "^") index += 1;
    if (this.text[index] === "]") index += 1;
    while (index < this.text.length) {
      const character = this.text[index];
      if (character === "\n") return undefined;
      if (character === "]") return index;
      if (character === "[" && /[:.=]/u.test(this.text[index + 1] ?? "")) {
        const close = this.text.indexOf(`${this.text[index + 1]}]`, index + 2);
        if (close < 0) return undefined;
        index = close + 2;
      } else index += 1;
    }
    return undefined;
  }

  private substitute(): boolean {
    const delimiter = this.text[this.at];
    if (delimiter === undefined || delimiter === "\n" || delimiter === "\\") return false;
    this.at += 1;
    if (!this.delimited(delimiter, true) || !this.delimited(delimiter, false)) return false;
    for (;;) {
      const flag = this.text[this.at] ?? "";
      if (/[gpiImM0-9e]/u.test(flag)) {
        this.at += 1;
      } else if (flag === "w") {
        this.at += 1;
        return this.file(this.writes);
      } else {
        return this.ends();
      }
    }
  }

  private transliterate(): boolean {
    const delimiter = this.text[this.at];
    if (delimiter === undefined || delimiter === "\n" || delimiter === "\\") return false;
    const length = (from: number, to: number) => this.text.slice(from, to).replace(/\\./gu, "x").length;
    const start = this.at + 1;
    this.at = start;
    if (!this.delimited(delimiter, false)) return false;
    const middle = this.at;
    if (!this.delimited(delimiter, false)) return false;
    return length(start, middle - 1) === length(middle, this.at - 1) && this.ends();
  }
}

const SCRIPT_OPTIONS_WITH_VALUE = new Set(["-l", "--line-length", "-I"]);
const BACKUP_SUFFIX = /^\.[\w.~-]+$/u;

interface SedArguments {
  readonly scripts: readonly SedWord[];
  readonly files: readonly string[];
  readonly inputs: readonly string[];
  readonly sandbox: boolean;
}

function sedArguments(args: readonly SedWord[]): SedArguments {
  const scripts: SedWord[] = [];
  const files: string[] = [];
  const operands: SedWord[] = [];
  let sandbox = false;
  let given = false;
  for (let index = 0; index < args.length; index += 1) {
    const word = args[index] as SedWord;
    const arg = word.value;
    if (arg === "--") {
      operands.push(...args.slice(index + 1));
      break;
    }
    if (arg === "-" || !arg.startsWith("-")) {
      operands.push(word);
      continue;
    }
    sandbox ||= arg === "--sandbox";
    const parsed = readSedOption(word, args[index + 1]);
    index += parsed.consumesNext ? 1 : 0;
    given = recordSedOption(parsed, files, scripts) || given;
  }
  if (!given && operands[0]) scripts.push(operands[0]);
  const inputs = operands.slice(given ? 0 : 1).map(({ value }) => value).filter((value) => value !== "-");
  return { scripts, files, inputs, sandbox };
}

interface SedOption {
  readonly kind: "file" | "expression" | "other";
  readonly word?: SedWord;
  readonly consumesNext?: boolean;
}

function recordSedOption(option: SedOption, files: string[], scripts: SedWord[]): boolean {
  if (option.kind === "other") return false;
  if (option.word === undefined) return true;
  if (option.kind === "file") files.push(option.word.value);
  else scripts.push(option.word);
  return true;
}

function readSedOption(word: SedWord, next: SedWord | undefined): SedOption {
  const arg = word.value;
  if (SCRIPT_OPTIONS_WITH_VALUE.has(arg)) return { kind: "other", consumesNext: true };
  if (!arg.startsWith("--")) return readShortSedOption(word, next);
  const equals = arg.indexOf("=");
  const name = equals < 0 ? arg : arg.slice(0, equals);
  if (name !== "--expression" && name !== "--file") return { kind: "other" };
  const kind = name === "--file" ? "file" : "expression";
  return equals < 0 ? { kind, word: next, consumesNext: true } : { kind, word: { ...word, value: arg.slice(equals + 1) } };
}

function readShortSedOption(word: SedWord, next: SedWord | undefined): SedOption {
  const [prefix = "", option] = /^-[A-Za-z]*?([efi])/u.exec(word.value) ?? [];
  if (option === undefined) return { kind: "other" };
  const attached = word.value.slice(prefix.length);
  if (option === "i") return { kind: "other", consumesNext: attached === "" && next?.dynamic === false && (next.value === "" || BACKUP_SUFFIX.test(next.value)) };
  const kind = option === "f" ? "file" : "expression";
  return attached === "" ? { kind, word: next, consumesNext: true } : { kind, word: { value: attached, dynamic: word.dynamic } };
}

export function sedInvocation(args: readonly string[]): { readonly scripts: readonly string[]; readonly files: readonly string[]; readonly sandbox: boolean } {
  const { scripts, files, sandbox } = sedArguments(args.map((value) => ({ value, dynamic: false })));
  return { scripts: scripts.map(({ value }) => value), files, sandbox };
}

const NO_EFFECTS: SedScriptEffects = { reads: [], writes: [], commands: [] };

export function readSedCall(args: readonly SedWord[]): SedCall {
  const { scripts, files, inputs, sandbox } = sedArguments(args);
  if (sandbox || scripts.length === 0) return { ...NO_EFFECTS, inputs, files, sandbox };
  const spelled = scripts.map(valuesBySpelling);
  const read = (assumed: boolean) => {
    const values: string[] = [];
    const text = scripts.map((script, index) => {
      if (!script.dynamic) return script.value;
      const parts = spelled[index] ?? (assumed ? maskedText(script.value) : [script.value]);
      return parts.map((part) => maskSedPart(part, values)).join("");
    }).join("\n");
    return values.length > LAST_VALUE - FIRST_VALUE ? NO_EFFECTS : new SedReader(text, values).read();
  };
  const found = read(true);
  const plain = scripts.some(({ dynamic }, index) => dynamic && spelled[index] === undefined) ? read(false) : NO_EFFECTS;
  const both = (pick: (effects: SedScriptEffects) => readonly string[]) => [...new Set([...pick(found), ...pick(plain)])];
  return {
    reads: both(({ reads }) => reads), writes: both(({ writes }) => writes), commands: both(({ commands }) => commands),
    inputs, files, sandbox,
  };
}

function maskSedPart(part: ScriptPart, values: string[]): string {
  if (typeof part === "string") return part;
  const code = FIRST_VALUE + values.push(part.value) - 1;
  return code <= LAST_VALUE ? String.fromCodePoint(code) : "";
}

function valuesBySpelling({ value, raw }: SedWord): readonly ScriptPart[] | undefined {
  const parts = maskedFromRaw(raw);
  return parts?.map((part) => typeof part === "string" ? part : part.value).join("") === value ? parts : undefined;
}

type ScriptPart = string | { readonly value: string };

function valueEnd(text: string, start: number): number | undefined {
  if (text[start] === "`") {
    const close = text.indexOf("`", start + 1);
    return close < 0 ? text.length : close + 1;
  }
  const next = text[start + 1] ?? "";
  if (next === "(" || next === "{") return braceValueEnd(text, start + 1, next);
  if (/[A-Za-z_]/u.test(next)) return start + 1 + (/^\w+/u.exec(text.slice(start + 1))?.[0].length ?? 0);
  return /[\d@*#?!$-]/u.test(next) ? start + 2 : undefined;
}

function braceValueEnd(text: string, start: number, open: "(" | "{"): number {
  const close = open === "(" ? ")" : "}";
  let depth = 1;
  let index = start + 1;
  while (index < text.length) {
    const character = text[index];
    index += character === "\\" ? 2 : 1;
    if (character === open) depth += 1;
    if (character === close && (depth -= 1) === 0) return index;
  }
  return text.length;
}

function maskedText(text: string): readonly ScriptPart[] {
  const parts: ScriptPart[] = [];
  let plain = "";
  let index = 0;
  while (index < text.length) {
    const end = text[index] === "$" || text[index] === "`" ? valueEnd(text, index) : undefined;
    if (end === undefined) {
      plain += text[index++];
      continue;
    }
    parts.push(plain, { value: text.slice(index, end) });
    plain = "";
    index = end;
  }
  return [...parts, plain];
}

function maskedFromRaw(raw: string | undefined): readonly ScriptPart[] | undefined {
  if (raw === undefined) return undefined;
  const parts: ScriptPart[] = [];
  let plain = "";
  let quote: "'" | '"' | undefined;
  let index = 0;
  while (index < raw.length) {
    const start = index++;
    const character = raw[start] ?? "";
    const next = raw[index] ?? "";
    const consumed = rawSedCharacter(character, next, quote);
    if (consumed === "unsupported") return undefined;
    if (consumed) {
      quote = consumed.quote;
      plain += consumed.text;
      index += consumed.advance;
      continue;
    }
    const end = character === "$" || character === "`" ? valueEnd(raw, start) : undefined;
    if (end === undefined) {
      plain += character;
      continue;
    }
    parts.push(plain, { value: raw.slice(start, end) });
    plain = "";
    index = end;
  }
  return quote === undefined ? [...parts, plain] : undefined;
}

type SedQuote = "'" | '"' | undefined;

function rawSedCharacter(character: string, next: string, quote: SedQuote): { quote: SedQuote; text: string; advance: number } | "unsupported" | undefined {
  if (quote === "'") return character === "'" ? { quote: undefined, text: "", advance: 0 } : { quote, text: character, advance: 0 };
  if (character === "\\") {
    if (quote === '"' && !/[$`"\\\n]/u.test(next)) return { quote, text: "\\", advance: 0 };
    return { quote, text: next === "\n" ? "" : next, advance: 1 };
  }
  if (character === '"' || character === "'") return { quote: quote === character ? undefined : character, text: "", advance: 0 };
  if (character === "$" && next === "'" && quote === undefined) return "unsupported";
  return undefined;
}
