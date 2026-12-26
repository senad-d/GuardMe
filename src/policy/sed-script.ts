export interface SedScriptEffects {
  readonly reads: readonly string[];
  readonly writes: readonly string[];
  readonly commands: readonly string[];
  readonly runsInput: boolean;
  readonly unknown: boolean;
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

export const SED_RUNS_INPUT_REASON = "This sed script runs its input as a command (the 'e' command without a command of its own, or the 'e' flag of 's').";
export const SED_UNKNOWN_REASON = "GuardMe cannot read this sed script to its end, so it cannot tell which files it writes or which commands it runs.";

const FIRST_VALUE = 0xe000;
const LAST_VALUE = 0xf8ff;
const isValue = (character: string | undefined): boolean => character !== undefined && character.charCodeAt(0) >= FIRST_VALUE && character.charCodeAt(0) <= LAST_VALUE;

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
  private runsInput = false;
  private readonly text: string;
  private readonly values: readonly string[];

  constructor(text: string, values: readonly string[]) {
    this.text = text;
    this.values = values;
  }

  read(): SedScriptEffects {
    const complete = this.script() && this.depth === 0;
    const unique = (names: readonly string[]) => [...new Set(names.map((name) => this.restore(name)))];
    return { reads: unique(this.reads), writes: unique(this.writes), commands: unique(this.commands), runsInput: this.runsInput, unknown: !complete };
  }

  private restore(text: string): string {
    return [...text].map((character) => isValue(character) ? this.values[character.charCodeAt(0) - FIRST_VALUE] ?? character : character).join("");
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
      this.skip(/[0-9]/u);
      return this.ends();
    }
    if (TEXT_ARGUMENT.has(name)) return this.textArgument();
    if (name === ":" || LABEL_ARGUMENT.has(name)) {
      this.skip(/[^;\n}]/u);
      return true;
    }
    if (name === "v") {
      this.skip(/[^;\n}]/u);
      return true;
    }
    if (name === "r" || name === "R" || name === "w" || name === "W") return this.file(name === "r" || name === "R" ? this.reads : this.writes);
    if (name === "e") {
      this.skip(/[ \t]/u);
      const command = this.restOfLine().trim();
      if (command === "") this.runsInput = true;
      else this.commands.push(command);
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
    if (/[0-9]/u.test(character) || isValue(character) || (second && (character === "+" || character === "~"))) {
      this.at += 1;
      while (/[0-9~]/u.test(this.text[this.at] ?? "") || isValue(this.text[this.at])) this.at += 1;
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
    for (; index < this.text.length; index += 1) {
      const character = this.text[index];
      if (character === "\n") return undefined;
      if (character === "[" && /[:.=]/u.test(this.text[index + 1] ?? "")) {
        const close = this.text.indexOf(`${this.text[index + 1]}]`, index + 2);
        if (close < 0) return undefined;
        index = close + 1;
      } else if (character === "]") {
        return index;
      }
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
      if (/[gpiImM0-9]/u.test(flag)) {
        this.at += 1;
      } else if (flag === "e") {
        this.runsInput = true;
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
    const next = args[index + 1];
    if (arg === "--") {
      operands.push(...args.slice(index + 1));
      break;
    }
    if (arg === "--sandbox") sandbox = true;
    if (arg === "--expression" || arg === "--file") {
      if (next && arg === "--file") files.push(next.value);
      else if (next) scripts.push(next);
      given = true;
      index += 1;
    } else if (arg.startsWith("--expression=")) {
      scripts.push({ value: arg.slice("--expression=".length), dynamic: word.dynamic });
      given = true;
    } else if (arg.startsWith("--file=")) {
      files.push(arg.slice("--file=".length));
      given = true;
    } else if (SCRIPT_OPTIONS_WITH_VALUE.has(arg)) {
      index += 1;
    } else if (arg === "-" || !arg.startsWith("-")) {
      operands.push(word);
    } else if (!arg.startsWith("--")) {
      const [prefix = "", option] = /^-[A-Za-z]*?([efi])/u.exec(arg) ?? [];
      const attached = arg.slice(prefix.length);
      if (option === "i") {
        if (attached === "" && next && !next.dynamic && (next.value === "" || BACKUP_SUFFIX.test(next.value))) index += 1;
      } else if (option) {
        const value = attached === "" ? next : { value: attached, dynamic: word.dynamic };
        if (attached === "") index += 1;
        if (value && option === "f") files.push(value.value);
        else if (value) scripts.push(value);
        given = true;
      }
    }
  }
  if (!given && operands[0]) scripts.push(operands[0]);
  const inputs = operands.slice(given ? 0 : 1).map(({ value }) => value).filter((value) => value !== "-");
  return { scripts, files, inputs, sandbox };
}

export function sedInvocation(args: readonly string[]): { readonly scripts: readonly string[]; readonly files: readonly string[]; readonly sandbox: boolean } {
  const { scripts, files, sandbox } = sedArguments(args.map((value) => ({ value, dynamic: false })));
  return { scripts: scripts.map(({ value }) => value), files, sandbox };
}

const NO_EFFECTS: SedScriptEffects = { reads: [], writes: [], commands: [], runsInput: false, unknown: false };

export function readSedCall(args: readonly SedWord[]): SedCall {
  const { scripts, files, inputs, sandbox } = sedArguments(args);
  if (sandbox || scripts.length === 0) return { ...NO_EFFECTS, inputs, files, sandbox };
  const spelled = scripts.map(valuesBySpelling);
  const read = (assumed: boolean) => {
    const values: string[] = [];
    const text = scripts.map((script, index) => {
      const parts = !script.dynamic ? [script.value] : spelled[index] ?? (assumed ? maskedText(script.value) : [script.value]);
      return parts.map((part) => typeof part === "string" ? part : String.fromCharCode(FIRST_VALUE + values.push(part.value) - 1)).join("");
    }).join("\n");
    return values.length > LAST_VALUE - FIRST_VALUE ? { ...NO_EFFECTS, unknown: true } : new SedReader(text, values).read();
  };
  const found = read(true);
  const plain = scripts.some(({ dynamic }, index) => dynamic && spelled[index] === undefined) ? read(false) : NO_EFFECTS;
  const both = (pick: (effects: SedScriptEffects) => readonly string[]) => [...new Set([...pick(found), ...pick(plain)])];
  return {
    reads: both(({ reads }) => reads), writes: both(({ writes }) => writes), commands: both(({ commands }) => commands),
    runsInput: found.runsInput || plain.runsInput, unknown: found.unknown, inputs, files, sandbox,
  };
}

function valuesBySpelling({ value, raw }: SedWord): readonly ScriptPart[] | undefined {
  const parts = maskedFromRaw(raw);
  return parts && parts.map((part) => typeof part === "string" ? part : part.value).join("") === value ? parts : undefined;
}

type ScriptPart = string | { readonly value: string };

function valueEnd(text: string, start: number): number | undefined {
  if (text[start] === "`") {
    const close = text.indexOf("`", start + 1);
    return close < 0 ? text.length : close + 1;
  }
  const next = text[start + 1] ?? "";
  if (next === "(" || next === "{") {
    const [open, close] = next === "(" ? ["(", ")"] : ["{", "}"];
    let depth = 0;
    for (let index = start + 1; index < text.length; index += 1) {
      if (text[index] === "\\") index += 1;
      else if (text[index] === open) depth += 1;
      else if (text[index] === close && (depth -= 1) === 0) return index + 1;
    }
    return text.length;
  }
  if (/[A-Za-z_]/u.test(next)) return start + 1 + (/^\w+/u.exec(text.slice(start + 1))?.[0].length ?? 0);
  return /[0-9@*#?!$-]/u.test(next) ? start + 2 : undefined;
}

function maskedText(text: string): readonly ScriptPart[] {
  const parts: ScriptPart[] = [];
  let plain = "";
  for (let index = 0; index < text.length; index += 1) {
    const end = text[index] === "$" || text[index] === "`" ? valueEnd(text, index) : undefined;
    if (end === undefined) {
      plain += text[index];
      continue;
    }
    parts.push(plain, { value: text.slice(index, end) });
    plain = "";
    index = end - 1;
  }
  return [...parts, plain];
}

function maskedFromRaw(raw: string | undefined): readonly ScriptPart[] | undefined {
  if (raw === undefined) return undefined;
  const parts: ScriptPart[] = [];
  let plain = "";
  let quote: "'" | '"' | undefined;
  for (let index = 0; index < raw.length; index += 1) {
    const character = raw[index] ?? "";
    if (quote === "'") {
      if (character === "'") quote = undefined;
      else plain += character;
    } else if (character === "\\") {
      const next = raw[index + 1] ?? "";
      if (quote === '"' && !/[$`"\\\n]/u.test(next)) plain += character;
      else {
        if (next !== "\n") plain += next;
        index += 1;
      }
    } else if (character === '"') {
      quote = quote === '"' ? undefined : '"';
    } else if (character === "'") {
      quote = "'";
    } else if (character === "$" && raw[index + 1] === "'" && quote === undefined) {
      return undefined;
    } else {
      const end = character === "$" || character === "`" ? valueEnd(raw, index) : undefined;
      if (end === undefined) {
        plain += character;
        continue;
      }
      parts.push(plain, { value: raw.slice(index, end) });
      plain = "";
      index = end - 1;
    }
  }
  return quote === undefined ? [...parts, plain] : undefined;
}
