import { basename } from "node:path";

import { extractCommandWords } from "./commands.ts";
import { composeConfigOptions } from "./docker-call.ts";
import { commandArguments } from "./global-options.ts";
import { STATE_TOOLS } from "./secret-env.ts";
import { addressesWithPassword, formsOf, type HiddenValue } from "./secret-values.ts";
import { collectStateValues, isFields, parsed, terraformStateValues, walk, type StateValues, type TerraformStateOptions } from "./terraform-state.ts";

const SHOWING_COMMANDS: ReadonlySet<string> = new Set(["show", "plan", "apply", "destroy", "refresh", "output", "console"]);

function withoutImageVersion(name: string): string {
  const lastLine = name.split(/[\r\n\u2028\u2029]/u).at(-1) ?? "";
  const version = lastLine.slice(1).search(/[:@]/u);
  return version < 0 ? name : name.slice(0, name.length - lastLine.length + version + 1);
}

export function shownOutputSource(command: string): string | undefined {
  if (!/terraform|tofu|terragrunt|compose/u.test(command.replace(/['"\\]/gu, ""))) return undefined;
  for (const { invocation } of extractCommandWords(command).segments) {
    const words = invocation.words.map(({ value }) => value);
    for (const [at, word] of words.entries()) {
      const tool = withoutImageVersion(basename(word)).replace(/^opentofu$/u, "tofu");
      const shown = STATE_TOOLS.has(tool) ? showingCommand(tool, words.slice(at + 1)) : undefined;
      if (shown) return `${tool}-${shown}`;
      const isCompose = /^(?:docker|podman)-compose$/u.test(tool);
      if ((isCompose || tool === "docker" || tool === "podman") && composeConfigOptions(words.slice(at + 1), !isCompose)) return "compose-config";
    }
  }
  return undefined;
}

// Terragrunt has many options with a value and hands the words behind `run` or `--` to Terraform.
function showingCommand(tool: string, args: readonly string[]): string | undefined {
  const words = tool === "terragrunt" ? args.map((word) => /^[a-z]+-all$/u.test(word) ? word.slice(0, -4) : word) : commandArguments(tool, args);
  const at = tool === "terragrunt" ? words.findIndex((word, index) => SHOWING_COMMANDS.has(word) || (word === "pull" && words[index - 1] === "state")) : Number(words[0] === "state");
  const shown = words[at] ?? "";
  if (words[at - 1] === "state") return shown === "show" || shown === "pull" ? `state-${shown}` : undefined;
  return SHOWING_COMMANDS.has(shown) ? shown : undefined;
}

// Terraform prints colour codes into a pipe too, unless it gets `-no-color`.
const COLOR = /\u001b\[[\d;]*m/gu;
// Terragrunt puts the time, the level, the unit and the name of the tool before each line of Terraform. `grep -n` and `cat -n` put the number of the line there.
const LOG_PREFIXES = [
  /^\d\d:\d\d:\d\d\S*\s+STD(?:OUT|ERR)\s+(?:\[[^\]]*\]\s)?(?:[\w./-]+: )?/u,
  /^time=\S+ level=std(?:out|err) .*?\bmsg=/u,
  /^\s*\d+[:\t-]/u,
];
// Terraform marks an added, removed, changed, replaced or read line, and a list item of YAML starts with `-` too.
const INDENT = /^\s*(?:(?:-\/\+|\+\/-|<=|[-+~│])\s+)*/u;

interface Line {
  readonly text: string;
  readonly column: number;
  readonly start: number;
  readonly end: number;
}

interface Place {
  readonly name: string;
  readonly column: number;
}

interface Block extends Place {
  readonly closer: string;
}

interface Token {
  readonly text: string;
  readonly quoted?: string;
}

type NamedValue = (name: string, value: string, shown?: readonly string[]) => void;

export function shownOutputValues(text: string, options: TerraformStateOptions): readonly HiddenValue[] {
  const values = collectStateValues(options);
  for (const document of jsonDocuments(text)) {
    walk(document, "", 0, values.addNamed);
    readMarks(document, 0, values);
  }
  const lines = linesOf(text);
  readLines(text, lines, (name, value, shown = []) => {
    walk(value, name, 0, (inner, found) => values.addNamed(inner, found, found === value ? shown : []));
  });
  const { source } = options;
  return [
    ...terraformStateValues(text, options),
    ...privateKeys(text, lines).map((forms) => ({ name: "private-key", source, forms })),
    ...values.found().map((value) => ({ ...value, forms: [...value.forms, ...value.forms.filter((form) => /[<>&]/u.test(form)).map(escapedByGo)] })),
    ...addressesWithPassword(text).map((address) => ({ name: "password", source, forms: formsOf(address) })),
  ];
}

function linesOf(text: string): readonly Line[] {
  const lines: Line[] = [];
  for (let start = 0; start <= text.length;) {
    const lineEnd = text.indexOf("\n", start);
    const end = lineEnd === -1 ? text.length : lineEnd;
    const clean = messageOf(text.slice(start, end).replace(COLOR, "")).trimEnd();
    const column = INDENT.exec(clean)?.[0].length ?? 0;
    lines.push({ text: clean.slice(column), column, start, end });
    start = end + 1;
  }
  return lines;
}

function messageOf(line: string): string {
  const logged = line.startsWith('{"time":') ? parsed(line) : undefined;
  if (isFields(logged) && typeof logged.msg === "string") return logged.msg;
  for (const prefix of LOG_PREFIXES) {
    const found = prefix.exec(line);
    if (found) return line.slice(found[0].length);
  }
  return line;
}

function readLines(source: string, lines: readonly Line[], add: NamedValue): void {
  const blocks: Block[] = [];
  let entry: Place | undefined;
  const addTo = (name: string | undefined, column: number, value: string, shown: readonly string[]): void => {
    const named = PAIRED_VALUE.test(name ?? "") && entry?.column === column ? entry.name : name;
    if (name === "name" || name === "key") entry = { name: value, column };
    else if (named !== undefined && !COMPUTED.test(value)) add(named, value, shown);
  };

  const readAssignments = ({ text, column }: Line, inherited: string | undefined): string | undefined => {
    let name = inherited;
    const plain = unquotedAssignment(text);
    if (plain) addTo(plain[0], column, plain[1], []);
    const tokens = tokensOf(text);
    for (const [at, { text: token, quoted }] of tokens.entries()) {
      if (isSign(tokens[at + 1], "=", ":", "is")) name = token;
      else if (quoted !== undefined && (at === 0 || isSign(tokens[at - 1], "=", ":", "->", ",", "[", "(", "is"))) addTo(name, column, token, [quoted]);
      else if (token === "{" || token === "}") entry = undefined;
    }
    return name;
  };

  const addHeredoc = (index: number, name: string, column: number, delimiter: string): void => {
    const body = heredocBody(lines, index, delimiter);
    if (body.length > 0) addTo(name, column, body.map((part) => part.text).join("\n"), [shownText(source, body)]);
  };
  for (const [index, line] of lines.entries()) {
    const { text, column } = line;
    if (text === "") continue;
    while ((blocks.at(-1)?.column ?? -1) > column) blocks.pop();
    const sibling = blocks.at(-1)?.column === column ? blocks.pop() : undefined;
    const closed = sibling && text.startsWith(sibling.closer) ? sibling : undefined;
    const name = readAssignments(line, closed?.name ?? blocks.at(-1)?.name);
    const [opener, delimiter] = OPENER.exec(text) ?? [];
    if (opener === undefined || name === undefined) continue;
    if (delimiter !== undefined) addHeredoc(index, name, column, delimiter);
    blocks.push({ name, column, closer: delimiter ?? CLOSERS[opener] ?? "" });
  }
}

const PAIRED_VALUE = /^(?:insecure_)?value$|^text$/u;
const isSign = (token: Token | undefined, ...signs: readonly string[]): boolean => token !== undefined && token.quoted === undefined && signs.includes(token.text);
const COMPUTED = /^(?:\$[({]|`|\{\{)/u;
const OPENER = /(?:[[{(]|<<-?(\w+))$/u;
const CLOSERS: Readonly<Record<string, string>> = { "[": "]", "{": "}", "(": ")" };
const TOKEN = /\s+|->|[\w.-]+|./uy;

function tokensOf(text: string): readonly Token[] {
  const tokens: Token[] = [];
  for (let at = 0; at < text.length;) {
    if (text[at] === '"') {
      const end = quoteEnd(text, at);
      const quoted = text.slice(at + 1, end);
      tokens.push({ text: unescaped(quoted), quoted });
      at = end + 1;
    } else {
      TOKEN.lastIndex = at;
      const token = TOKEN.exec(text)?.[0] ?? " ";
      if (token.trim() !== "") tokens.push({ text: token });
      at += token.length;
    }
  }
  return tokens;
}

function quoteEnd(text: string, open: number): number {
  for (let at = open + 1; at < text.length; at += 1) {
    if (text[at] === "\\") at += 1;
    else if (text[at] === '"') return at;
  }
  return text.length;
}

function unescaped(quoted: string): string {
  try {
    return JSON.parse(`"${quoted}"`) as string;
  } catch {
    return quoted;
  }
}

// A heredoc holds shell or YAML lines, and `grep` shows them without the heredoc. `random_password.db: Creating...` is a progress line of Terraform.
const ASSIGNER = /^(?:export|set|ENV)\s+/u;
const TIGHT = /^([\w.-]+)=(?:'([^']*)'|([^\s"';&|]+))/u;
const SPACED_FIELD = /^([\w.-]+)(:|\s+=)\s+/u;
const SPACED_VALUE = /^(?:'([^']*)'|([^\s"'([{<]\S*))(?:\s+#.*)?$/u;

function unquotedAssignment(text: string): readonly [name: string, value: string] | undefined {
  const [, tightName, tightQuoted, tight] = TIGHT.exec(text.replace(ASSIGNER, "")) ?? [];
  if (tightName !== undefined) return [tightName, tightQuoted ?? tight ?? ""];
  const [prefix, name, sign] = SPACED_FIELD.exec(text) ?? [];
  if (prefix === undefined || name === undefined) return undefined;
  const matched = SPACED_VALUE.exec(text.slice(prefix.length));
  if (matched === null) return undefined;
  const value = matched[1] ?? matched[2] ?? "";
  if (sign === ":" ? name.includes(".") : /^[\d.]+$|[([{]$/u.test(value)) return undefined;
  return [name, value];
}

// The body stands deeper than the name, and `terraform output` and `terraform console` print it as it is.
function heredocBody(lines: readonly Line[], head: number, delimiter: string): readonly Line[] {
  const column = lines[head]?.column ?? 0;
  const deeper: Line[] = [];
  let isDeeper = true;
  for (let at = head + 1; at < lines.length; at += 1) {
    const line = lines[at];
    if (!line) break;
    if (line.column <= column && line.text.startsWith(delimiter) && !/^\w/u.test(line.text.slice(delimiter.length))) return lines.slice(head + 1, at).filter(({ text }) => text !== "");
    if (line.text === "") continue;
    if (line.column < column) break;
    isDeeper &&= line.column > column;
    if (isDeeper) deeper.push(line);
  }
  return deeper;
}

const KEY_START = /-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----$/u;
const KEY_END = /^-----END (?:[A-Z0-9]+ )*PRIVATE KEY-----/u;
const KEY_LINE = /^(?:[\w+/=]+|(?:Proc-Type|DEK-Info): .*)?$/u;

const isKeyBody = (text: string, isLast: boolean): boolean => text !== "" && KEY_LINE.test(text) && (isLast || text.length >= 40);

function privateKeys(source: string, lines: readonly Line[]): readonly (readonly string[])[] {
  const keys: (readonly string[])[] = [];
  let at = 0;
  while (at < lines.length) {
    const text = lines[at]?.text ?? "";
    const isCutAbove = KEY_END.test(text);
    if (!isCutAbove && !KEY_START.test(text)) {
      at += 1;
      continue;
    }
    const first = isCutAbove ? keyStartAbove(lines, at) : at;
    const last = isCutAbove ? at : keyEndBelow(lines, at);
    if (!isCutAbove || first < last) {
      const block = lines.slice(first, last + 1).filter((line) => line.text !== "");
      keys.push([shownText(source, block), ...formsOf(block.map((line) => line.text).join("\n"))]);
    }
    at = last + 1;
  }
  return keys;
}

function keyStartAbove(lines: readonly Line[], end: number): number {
  let first = end;
  while (isKeyBody(lines[first - 1]?.text ?? "", first === end)) first -= 1;
  return first;
}

function keyEndBelow(lines: readonly Line[], start: number): number {
  let end = start;
  while (end + 1 < lines.length && KEY_LINE.test(lines[end + 1]?.text ?? "")) end += 1;
  return KEY_END.test(lines[end + 1]?.text ?? "") ? end + 1 : end;
}

function shownText(source: string, lines: readonly Line[]): string {
  const [first, last] = [lines[0], lines.at(-1)];
  if (!first || !last) return "";
  const from = source.slice(0, first.end).lastIndexOf(first.text);
  return source.slice(Math.max(from, first.start), last.end);
}

function jsonDocuments(text: string): readonly unknown[] {
  const whole = parsed(text);
  return whole === undefined ? text.split("\n").map(parsed).filter((document) => document !== undefined) : [whole];
}

const MAX_JSON_DEPTH = 64;
// `terraform show -json` puts the marks of sensitive values beside the values, in an object of the same shape.
const MARKS: readonly (readonly [values: string, marks: string])[] = [["values", "sensitive_values"], ["before", "before_sensitive"], ["after", "after_sensitive"]];

function readMarks(value: unknown, depth: number, values: StateValues): void {
  if (depth >= MAX_JSON_DEPTH || typeof value !== "object" || value === null) return;
  if (isFields(value)) for (const [plain, marks] of MARKS) addByMarks("", value[plain], value[marks], values);
  for (const [name, item] of Object.entries(value)) {
    if (isFields(item) && "value" in item) {
      if (item.sensitive === true) values.addMarked(name, item.value);
      walk(item.value, name, 0, values.addNamed);
    }
    readMarks(item, depth + 1, values);
  }
}

function addByMarks(name: string, value: unknown, marks: unknown, values: StateValues): void {
  if (marks === true) {
    values.addMarked(name, value);
  } else if (Array.isArray(marks) && Array.isArray(value)) {
    for (const [index, mark] of marks.entries()) addByMarks(name, value[index], mark, values);
  } else if (isFields(marks) && isFields(value)) {
    for (const [key, mark] of Object.entries(marks)) if (Object.hasOwn(value, key)) addByMarks(key, value[key], mark, values);
  }
}

// Go writes these characters as escapes into JSON.
function escapedByGo(text: string): string {
  return text.replace(/[<>&]/gu, (char) => String.raw`\u00${char.codePointAt(0)!.toString(16)}`);
}
