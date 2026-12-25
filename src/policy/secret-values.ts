import { existsSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { isSecretEnvName, SECRET_VARIABLES_ENV } from "./secret-env.ts";

export interface HiddenValue {
  readonly name: string;
  readonly source?: string;
  readonly forms: readonly string[];
}

export interface HiddenText {
  readonly text: string;
  readonly names: readonly string[];
}

const MIN_VALUE_LENGTH = 8;
const MIN_PART_LENGTH = 12;
const MIN_LINE_LENGTH = 16;
const WORD_LENGTH = 16;
const WORD = /^[A-Za-z]+$/u;
const MAX_QUOTED_VALUE = 16 * 1024;

export function hiddenMarker(name: string, source?: string): string {
  return source === undefined ? `[hidden by GuardMe: $${name}]` : `[hidden by GuardMe: ${name} in ${source}]`;
}

export function declaredSecretNames(environment: Readonly<Record<string, string | undefined>>): ReadonlySet<string> {
  return new Set((environment[SECRET_VARIABLES_ENV] ?? "").split(/[\s,]+/u).filter(Boolean));
}

export function hiddenValues(environment: Readonly<Record<string, string | undefined>>): readonly HiddenValue[] {
  const declared = declaredSecretNames(environment);
  const values: HiddenValue[] = [];
  for (const [name, value] of Object.entries(environment)) {
    if (!value || name === SECRET_VARIABLES_ENV || !(declared.has(name) || isSecretEnvName(name)) || !holdsSecret(value, declared.has(name))) continue;
    values.push({ name, forms: formsOf(value) });
  }
  return values;
}

export interface EnvFileOptions {
  readonly source: string;
  readonly folder: string;
  readonly declared: ReadonlySet<string>;
  readonly templateValues?: ReadonlySet<string>;
}

export function envFileValues(text: string, { source, folder, declared, templateValues }: EnvFileOptions): readonly HiddenValue[] {
  const values: HiddenValue[] = [];
  for (const [name, candidates] of envFileEntries(text)) {
    const isDeclared = declared.has(name);
    if (!isDeclared && !isSecretEnvName(name)) continue;
    const forms = new Set<string>();
    for (const candidate of candidates) {
      if ((isDeclared || !templateValues?.has(candidate)) && holdsSecret(candidate, isDeclared, folder)) for (const form of formsOf(candidate)) forms.add(form);
    }
    if (forms.size > 0) values.push({ name, source, forms: [...forms].sort((a, b) => b.length - a.length) });
  }
  return values;
}

export function envFileTexts(text: string): readonly string[] {
  return [...envFileEntries(text).values()].flatMap((candidates) => [...candidates]);
}

const ENV_KEY = /^\s*(?:export\s+)?([\w.-]+)\s*(?:=|:\s)\s*/u;
const ENV_QUOTES: ReadonlySet<string | undefined> = new Set(['"', "'", "`"]);

// dotenv reads `KEY=value`, `KEY: value` and `export KEY=value`. A value in quotes may span lines, and `\n` between double quotes is a line end.
// Other loaders end an unquoted value at ` #` or keep the `#`, so each reading of an unquoted line counts as a value.
function envFileEntries(text: string): ReadonlyMap<string, ReadonlySet<string>> {
  const entries = new Map<string, Set<string>>();
  const add = (name: string, value: string): void => {
    if (value === "") return;
    const values = entries.get(name) ?? new Set<string>();
    values.add(value);
    entries.set(name, values);
  };
  const source = text.replace(/\r\n?/gu, "\n");
  for (let at = 0; at < source.length;) {
    const lineEnd = source.indexOf("\n", at);
    const end = lineEnd === -1 ? source.length : lineEnd;
    const line = source.slice(at, end);
    const head = ENV_KEY.exec(line);
    if (head?.[1] !== undefined) {
      const name = head[1];
      const start = at + head[0].length;
      const quote = source[start];
      const inner = ENV_QUOTES.has(quote) ? quotedValue(source, start, quote ?? "") : undefined;
      if (inner === undefined) {
        const rest = line.slice(head[0].length);
        add(name, rest.trim());
        add(name, rest.replace(/\s#.*$/u, "").trim());
        add(name, rest.replace(/#.*$/u, "").trim());
      } else {
        add(name, inner);
        add(name, inner.replace(/\\(["'`\\])/gu, "$1"));
        if (quote === '"') add(name, inner.replace(/\\n/gu, "\n").replace(/\\r/gu, "\r"));
      }
    }
    at = end + 1;
  }
  return entries;
}

function quotedValue(source: string, open: number, quote: string): string | undefined {
  const limit = Math.min(source.length, open + 1 + MAX_QUOTED_VALUE);
  for (let index = open + 1; index < limit; index += 1) {
    if (source[index] === "\\") {
      index += 1;
    } else if (source[index] === quote) {
      const lineEnd = source.indexOf("\n", index);
      const behind = source.slice(index + 1, lineEnd === -1 ? source.length : lineEnd);
      return /^\s*(?:#.*)?$/u.test(behind) ? source.slice(open + 1, index) : undefined;
    }
  }
  return undefined;
}

export function hideValues(text: string, values: readonly HiddenValue[]): HiddenText {
  const found: { readonly start: number; readonly end: number; readonly value: HiddenValue }[] = [];
  for (const value of values) {
    for (const form of value.forms) {
      for (let start = text.indexOf(form); start >= 0; start = text.indexOf(form, start + form.length)) {
        found.push({ start, end: start + form.length, value });
      }
    }
  }
  if (found.length === 0) return { text, names: [] };
  found.sort((a, b) => a.start - b.start || b.end - a.end);
  const names = new Set<string>();
  let shown = "";
  let cursor = 0;
  for (const { start, end, value: { name, source } } of found) {
    if (start >= cursor) {
      shown += text.slice(cursor, start) + hiddenMarker(name, source);
      names.add(source === undefined ? name : `${name} in ${source}`);
    }
    cursor = Math.max(cursor, end);
  }
  return { text: shown + text.slice(cursor), names: [...names] };
}

function holdsSecret(value: string, declared: boolean, folder?: string): boolean {
  if (value.length < MIN_VALUE_LENGTH) return false;
  if (declared) return true;
  if (value.length < WORD_LENGTH && WORD.test(value)) return false;
  return !namesFile(value, folder);
}

function namesFile(value: string, folder: string | undefined): boolean {
  if (isAbsolute(value)) return existsSync(value);
  return folder !== undefined && value.includes("/") && !/[\0\n]/u.test(value) && existsSync(resolve(folder, value));
}

function formsOf(value: string): readonly string[] {
  const forms = new Set<string>();
  const add = (form: string, least = MIN_VALUE_LENGTH): void => {
    if (form.length >= least) forms.add(form);
  };
  for (const secret of [value, ...passwordsOf(value)]) {
    add(secret);
    add(JSON.stringify(secret).slice(1, -1));
    add(percentEncoded(secret));
    for (const encoded of base64Forms(secret)) add(encoded, MIN_PART_LENGTH);
  }
  for (const line of value.includes("\n") ? value.split(/\r?\n/u) : []) {
    if (!line.startsWith("-----")) add(line.trim(), MIN_LINE_LENGTH);
  }
  return [...forms].sort((a, b) => b.length - a.length);
}

function passwordsOf(value: string): readonly string[] {
  if (!value.includes("://")) return [];
  try {
    const { password } = new URL(value);
    const plain = decodeURIComponent(password);
    return [password, plain].filter((part) => holdsSecret(part, false));
  } catch {
    return [];
  }
}

function percentEncoded(secret: string): string {
  try {
    return encodeURIComponent(secret);
  } catch {
    return secret;
  }
}

function base64Forms(secret: string): readonly string[] {
  const bytes = Buffer.from(secret, "utf8");
  const whole = bytes.toString("base64");
  const forms = [whole, whole.replace(/=+$/u, "")];
  for (const shift of [0, 1, 2]) {
    const encoded = Buffer.concat([Buffer.alloc(shift), bytes]).toString("base64");
    forms.push(encoded.slice(Math.ceil((shift * 8) / 6), Math.floor(((shift + bytes.length) * 8) / 6)));
  }
  return [...forms, ...forms.map((form) => form.replaceAll("+", "-").replaceAll("/", "_"))];
}
