import { existsSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";

import { PRIVATE_KEY_EDGE } from "./private-keys.ts";
import { isGenericStoreKey, isHarmlessEnvName, isSecretEnvName, isStoreKeyName, namesGitSetting, SECRET_VARIABLES_ENV } from "./secret-env.ts";

export interface HiddenValue {
  readonly name: string;
  readonly source?: string;
  readonly forms: readonly string[];
  readonly inParts?: boolean;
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
const CAPITALS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const SMALLS = CAPITALS.toLowerCase();
const DIGITS = "0123456789";
// base64, base64url, base62, base36, base32 and hex spell their alphabet as these rows in one of these orders, and code that encodes carries it as text.
const ALPHABET_TEXTS = [
  `${CAPITALS}${SMALLS}${DIGITS}+/`,
  `${CAPITALS}${SMALLS}${DIGITS}-_`,
  `${DIGITS}${CAPITALS}${SMALLS}`,
  `${DIGITS}${SMALLS}${CAPITALS}`,
  `${SMALLS}${CAPITALS}${DIGITS}`,
  `${DIGITS}${DIGITS}`,
  `${CAPITALS}234567`,
];
const MAX_QUOTED_VALUE = 16 * 1024;

const MAX_MARKER_NAME = 64;
const MAX_MARKER_SOURCE = 120;
const NO_LABEL_CHARACTER = /[^\w.~/@:+-]/gu;

export function hiddenMarker(name: string, source?: string): string {
  const shownName = name.replace(NO_LABEL_CHARACTER, "?").slice(0, MAX_MARKER_NAME);
  return source === undefined ? `[hidden by GuardMe: $${shownName}]` : `[hidden by GuardMe: ${shownName} in ${source.replace(NO_LABEL_CHARACTER, "?").slice(-MAX_MARKER_SOURCE)}]`;
}

export function hiddenMarkersIn(text: string): readonly string[] {
  return text.match(/\[hidden by GuardMe: [^\]\n]+\]/gu) ?? [];
}

export function declaredSecretNames(environment: Readonly<Record<string, string | undefined>>): ReadonlySet<string> {
  return new Set((environment[SECRET_VARIABLES_ENV] ?? "").split(/[\s,]+/u).filter(Boolean));
}

export interface HiddenValueOptions {
  readonly everyValue?: boolean;
}

export function hiddenValues(environment: Readonly<Record<string, string | undefined>>, { everyValue = false }: HiddenValueOptions = {}): readonly HiddenValue[] {
  const declared = declaredSecretNames(environment);
  const values: HiddenValue[] = [];
  for (const [name, value] of Object.entries(environment)) {
    if (!value || name === SECRET_VARIABLES_ENV || (!declared.has(name) && namesGitSetting(name, value))) continue;
    const namedSecret = (declared.has(name) || isSecretEnvName(name)) && holdsSecret(value, declared.has(name));
    if (namedSecret || (everyValue && !isHarmlessValue(name, value))) values.push({ name, forms: formsOf(value), ...(everyValue ? { inParts: true } : {}) });
  }
  return values;
}

// Check once from the start of each run, stopping at its first colon.
const ADDRESS_PASSWORD = /(?<![^\s/@])[^\s/@:]*:[^\s/@]+@/u;

function isHarmlessValue(name: string, value: string): boolean {
  if (value.length < MIN_VALUE_LENGTH || VARIABLE_REFERENCE.test(value) || isAlphabetPart(value)) return true;
  if (isHarmlessEnvName(name)) return !ADDRESS_PASSWORD.test(value);
  const parts = value.split(":");
  return parts.length > 1 ? parts.every((part) => part === "" || isAbsolute(part)) : isAbsolute(value) && existsSync(value);
}

export interface EnvFileOptions {
  readonly source: string;
  readonly folder: string;
  readonly declared: ReadonlySet<string>;
  readonly templateValues?: ReadonlySet<string>;
  readonly isSecretName?: (name: string) => boolean;
  readonly isSecretValue?: (name: string, value: string) => boolean;
}

export function envFileValues(text: string, options: EnvFileOptions): readonly HiddenValue[] {
  const { source, declared, isSecretName = isSecretEnvName } = options;
  const values: HiddenValue[] = [];
  for (const [name, candidates] of envFileEntries(text)) {
    const isDeclared = declared.has(name);
    if (!isDeclared && !isSecretName(name)) continue;
    const forms = envEntryForms(name, candidates, isDeclared, options);
    if (forms.length > 0) values.push({ name, source, forms });
  }
  return values;
}

function envEntryForms(name: string, candidates: ReadonlySet<string>, isDeclared: boolean, { folder, templateValues, isSecretValue }: EnvFileOptions): readonly string[] {
  const forms = new Set<string>();
  for (const candidate of candidates) {
    const holds = isSecretValue ? isSecretValue(name, candidate) : holdsSecret(candidate, isDeclared, folder);
    if (!holds || (!isDeclared && templateValues?.has(candidate))) continue;
    for (const form of formsOf(candidate)) forms.add(form);
  }
  return [...forms].sort((a, b) => b.length - a.length);
}

export function envFileTexts(text: string): readonly string[] {
  return [...envFileEntries(text).values()].flatMap((candidates) => [...candidates]);
}

const NPMRC_SECRET = /^_?(?:auth|authtoken|password|token|key|secret|otp)$|(?:token|password|secret)$/iu;

// npm reads `key=value` lines. A key for one registry ends in `:_authToken`, `:_auth` or `:_password`, and a line that starts with `;` or `#` is a comment.
export function npmrcValues(text: string, { source, folder }: Pick<EnvFileOptions, "source" | "folder">): readonly HiddenValue[] {
  const values: HiddenValue[] = [];
  for (const line of text.split(/\r?\n/u)) {
    const at = line.indexOf("=");
    if (at <= 0 || /^\s*[;#]/u.test(line)) continue;
    const name = line.slice(0, at).trim().split(":").at(-1) ?? "";
    const value = line.slice(at + 1).trim().replace(/^(["'])(.*)\1$/u, "$2");
    if (NPMRC_SECRET.test(name) && holdsSecret(value, false, folder)) values.push({ name, source, forms: formsOf(value) });
  }
  return values;
}

// A netrc file is a row of words. The word behind `password` or `account` is the secret of the machine named before it.
export function netrcValues(text: string, { source, folder }: Pick<EnvFileOptions, "source" | "folder">): readonly HiddenValue[] {
  const words = text.split(/\s+/u).filter(Boolean);
  const values: HiddenValue[] = [];
  for (const [index, word] of words.entries()) {
    const value = words[index + 1];
    if ((word === "password" || word === "account") && value !== undefined && holdsSecret(value, false, folder)) values.push({ name: word, source, forms: formsOf(value) });
  }
  return values;
}

// Start each scheme scan at the edge of a run; capture from the first letter.
const ADDRESS = /(?<![A-Za-z0-9+.-])[0-9+.-]*([A-Za-z][A-Za-z0-9+.-]*:\/\/[^\s"'<>`]+)/gu;
const ONE_WORD = /^[^\s=:]{16,}=*$/u;
const NAMES_A_VARIABLE = /^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/u;
const MAX_STORE_DEPTH = 16;
const MAX_STORE_VALUES = 512;

export interface StoreFileOptions {
  readonly source: string;
  readonly folder: string;
  readonly declared?: ReadonlySet<string>;
}

// A credential store holds a private key between PEM lines, JSON, `key = value` or `key: value` lines, an address with a password, or one token and nothing else.
// Pi runs a `key` of its auth.json that starts with `!` as a command, and takes one written like `SERVICE_API_KEY` for the name of a variable.
export function storeFileValues(text: string, { source, folder, declared = new Set() }: StoreFileOptions): readonly HiddenValue[] {
  const values: HiddenValue[] = [];
  const add = (name: string, value: string): void => {
    if (values.length < MAX_STORE_VALUES) values.push({ name, source, forms: formsOf(value) });
  };
  const isSecret = (name: string, value: string): boolean => (declared.has(name) ? holdsSecret(value, true, folder) : isStoreKeyName(name) && isStoreSecret(name, value, folder));
  for (const block of privateKeyBlocks(text)) add("private-key", block);
  const json = parsedJson(text);
  if (json === undefined) {
    const inLines = envFileValues(text, { source, folder, declared, isSecretName: isStoreKeyName, isSecretValue: isSecret });
    values.push(...inLines.slice(0, MAX_STORE_VALUES - values.length));
    for (const [, name = "", body = ""] of text.matchAll(/<(\w+)>\s*(?!\$\{)([^<\s][^<]*)<\/\1>/gu)) {
      const value = body.trimEnd();
      if (isSecret(name, value)) add(name, value);
    }
    const word = text.trim().replace(/^(["'])(.*)\1$/u, "$2");
    if (!word.startsWith("<") && ONE_WORD.test(word) && holdsSecret(word, false, folder)) add("token", word);
  } else {
    forEachJsonText(json, "", 0, (name, value) => {
      if (isSecret(name, value)) add(name, value);
    });
  }
  for (const address of addressesWithPassword(text)) add("password", address);
  return values;
}

export function addressesWithPassword(text: string): readonly string[] {
  return [...text.matchAll(ADDRESS)].flatMap(([, address]) => (address !== undefined && passwordsOf(address).length > 0 ? [address] : []));
}

function privateKeyBlocks(text: string): readonly string[] {
  const blocks: string[] = [];
  let start: number | undefined;
  for (const edge of text.matchAll(PRIVATE_KEY_EDGE)) {
    if (edge[1] === "BEGIN") {
      start ??= edge.index;
    } else if (start !== undefined) {
      blocks.push(text.slice(start, edge.index + edge[0].length));
      start = undefined;
    }
  }
  return blocks;
}

function isStoreSecret(name: string, value: string, folder: string): boolean {
  if (/^!\S*\s/u.test(value) || NAMES_A_VARIABLE.test(value) || !holdsSecret(value, false, folder)) return false;
  return !isGenericStoreKey(name) || (value.length >= WORD_LENGTH && !/\s/u.test(value) && /\d/u.test(value));
}

function parsedJson(text: string): unknown {
  const start = text.trimStart()[0];
  if (start !== "{" && start !== "[") return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

function forEachJsonText(value: unknown, name: string, depth: number, found: (name: string, value: string) => void): void {
  if (typeof value === "string") found(name, value);
  if (typeof value !== "object" || value === null || depth >= MAX_STORE_DEPTH) return;
  for (const [key, item] of Array.isArray(value) ? value.map((entry): [string, unknown] => [name, entry]) : Object.entries(value)) forEachJsonText(item, key, depth + 1, found);
}

const ENV_KEY = /^\s*(?:export\s+)?([\w.-]+)\s*(?:=|:\s)\s*/u;
const ENV_QUOTES: ReadonlySet<string> = new Set(['"', "'", "`"]);

// dotenv reads `KEY=value`, `KEY: value` and `export KEY=value`. A value in quotes may span lines, and `\n` between double quotes is a line end.
// Other loaders end an unquoted value at ` #` or keep the `#`, so each reading of an unquoted line counts as a value.
export function envFileEntries(text: string): ReadonlyMap<string, ReadonlySet<string>> {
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
      for (const value of envValueCandidates(source, at + head[0].length, end)) add(name, value);
    }
    at = end + 1;
  }
  return entries;
}

function envValueCandidates(source: string, start: number, end: number): readonly string[] {
  const quote = source[start];
  const inner = quote !== undefined && ENV_QUOTES.has(quote) ? quotedValue(source, start, quote) : undefined;
  if (inner === undefined) return unquotedValues(source.slice(start, end));
  const values = [inner, inner.replace(/\\(["'`\\])/gu, "$1")];
  if (quote === '"') values.push(inner.replaceAll(String.raw`\n`, "\n").replaceAll(String.raw`\r`, "\r"));
  return values;
}

function unquotedValues(line: string): readonly string[] {
  // Only strip a comment that reaches the end without crossing a line separator.
  const start = Math.max(0, line.lastIndexOf("\u2028"), line.lastIndexOf("\u2029"));
  const tight = line.indexOf("#", start);
  const spaced = line.slice(start).search(/\s#/u);
  return [
    line.trim(),
    line.slice(0, spaced === -1 ? undefined : start + spaced).trim(),
    line.slice(0, tight === -1 ? undefined : tight).trim(),
  ];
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

interface Hit {
  readonly start: number;
  readonly end: number;
  readonly value: HiddenValue;
}

interface KnownForm {
  readonly form: string;
  readonly value: HiddenValue;
  readonly startsWith?: KnownForm;
}

export function hideValues(text: string, values: readonly HiddenValue[]): HiddenText {
  return valueHider(values)(text);
}

export function valueHider(values: readonly HiddenValue[]): (text: string) => HiddenText {
  const forms = formsByStart(values);
  const listed = values.filter(({ inParts }) => inParts);
  const parts = formsByPart(listed);
  return (text) => {
    const found = [...wholeForms(text, forms), ...listed.flatMap((value) => cutBehindName(text, value)), ...cutForms(text, parts)];
    return found.length === 0 ? { text, names: [] } : withMarkers(text, found);
  };
}

function formsByStart(values: readonly HiddenValue[]): ReadonlyMap<string, readonly KnownForm[]> {
  const valueOf = new Map<string, HiddenValue>();
  for (const value of values) {
    for (const form of value.forms) if (!valueOf.has(form)) valueOf.set(form, value);
  }
  const byStart = new Map<string, KnownForm[]>();
  let last: KnownForm | undefined;
  for (const [form, value] of [...valueOf].sort(([a], [b]) => (a < b ? -1 : 1))) {
    while (last && !form.startsWith(last.form)) last = last.startsWith;
    const known: KnownForm = { form, value, ...(last ? { startsWith: last } : {}) };
    const start = form.slice(0, MIN_VALUE_LENGTH);
    byStart.set(start, byStart.get(start) ?? []);
    byStart.get(start)?.push(known);
    last = known;
  }
  return byStart;
}

function wholeForms(text: string, byStart: ReadonlyMap<string, readonly KnownForm[]>): readonly Hit[] {
  const found: Hit[] = [];
  if (byStart.size === 0) return found;
  for (let start = 0; start + MIN_VALUE_LENGTH <= text.length; start += 1) {
    const known = byStart.get(text.slice(start, start + MIN_VALUE_LENGTH));
    const longest = known && longestForm(text, start, known);
    if (longest) found.push({ start, end: start + longest.form.length, value: longest.value });
  }
  return found;
}

function longestForm(text: string, start: number, sorted: readonly KnownForm[]): KnownForm | undefined {
  const behind = text.slice(start);
  let low = 0;
  for (let high = sorted.length; low < high;) {
    const middle = (low + high) >> 1;
    if ((sorted[middle]?.form ?? "") <= behind) low = middle + 1;
    else high = middle;
  }
  let known: KnownForm | undefined = sorted[low - 1];
  const shared = known ? sharedLength(text, start, known.form, 0) : 0;
  while (known && known.form.length > shared) known = known.startsWith;
  return known;
}

const MIN_CUT_LENGTH = 4;
const MAX_NAME_GAP = 8;

function cutBehindName(text: string, value: HiddenValue): readonly Hit[] {
  const { name, forms } = value;
  const found: Hit[] = [];
  for (let at = text.indexOf(name); at >= 0; at = text.indexOf(name, at + name.length)) {
    if (/\w/u.test(text[at - 1] ?? "")) continue;
    const behind = at + name.length;
    let longest: Hit | undefined;
    for (let start = behind; start < behind + MAX_NAME_GAP && /\W/u.test(text[start] ?? "a"); start += 1) {
      const length = Math.max(...forms.map((form) => sharedLength(text, start + 1, form, 0)));
      if (length >= MIN_CUT_LENGTH && start + 1 + length > (longest?.end ?? 0)) longest = { start: start + 1, end: start + 1 + length, value };
    }
    if (longest) found.push(longest);
  }
  return found;
}

function sharedLength(text: string, start: number, form: string, offset: number): number {
  let length = 0;
  while (offset + length < form.length && text[start + length] === form[offset + length]) length += 1;
  return length;
}

interface FormPart extends KnownForm {
  readonly offset: number;
}

function formsByPart(values: readonly HiddenValue[]): ReadonlyMap<string, FormPart> {
  const byPart = new Map<string, FormPart>();
  for (const value of values) {
    for (const form of value.forms) {
      if (form.length < WORD_LENGTH || /\s|:\/\/|^\//u.test(form) || !looksRandom(form)) continue;
      for (let offset = 0; offset + MIN_VALUE_LENGTH <= form.length; offset += 1) {
        const part = form.slice(offset, offset + MIN_VALUE_LENGTH);
        if (!byPart.has(part)) byPart.set(part, { form, offset, value });
      }
    }
  }
  return byPart;
}

function looksRandom(text: string): boolean {
  return /[A-Za-z]/u.test(text) && (/\d/u.test(text) || (/[a-z]/u.test(text) && /[A-Z]/u.test(text)));
}

function cutForms(text: string, byPart: ReadonlyMap<string, FormPart>): readonly Hit[] {
  const found: Hit[] = [];
  if (byPart.size === 0) return found;
  for (let start = 0; start + MIN_VALUE_LENGTH <= text.length;) {
    const part = byPart.get(text.slice(start, start + MIN_VALUE_LENGTH));
    const length = part ? sharedLength(text, start, part.form, part.offset) : MIN_VALUE_LENGTH;
    if (part) {
      const shown = text.slice(start, start + length);
      if (looksRandom(shown) && !isAlphabetPart(shown)) found.push({ start, end: start + length, value: part.value });
    }
    start += length - MIN_VALUE_LENGTH + 1;
  }
  return found;
}

function withMarkers(text: string, found: Hit[]): HiddenText {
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

// A shell replaces $NAME, ${NAME} and $(command) when it reads the value.
const VARIABLE_REFERENCE = /^\$(?:\{[A-Za-z_]\w*(?:[:?+=-][^}]*)?\}|[A-Za-z_]\w*|\([^()]*\))$/u;

export function holdsSecret(value: string, declared: boolean, folder?: string): boolean {
  if (value.length < MIN_VALUE_LENGTH || VARIABLE_REFERENCE.test(value)) return false;
  if (declared) return true;
  if ((value.length < WORD_LENGTH && WORD.test(value)) || isAlphabetPart(value)) return false;
  return !namesFile(value, folder);
}

function isAlphabetPart(value: string): boolean {
  return ALPHABET_TEXTS.some((text) => text.includes(value));
}

function namesFile(value: string, folder: string | undefined): boolean {
  if (isAbsolute(value)) return existsSync(value);
  return folder !== undefined && value.includes("/") && !/[\0\n]/u.test(value) && existsSync(resolve(folder, value));
}

export function formsOf(value: string): readonly string[] {
  const forms = new Set<string>();
  const add = (form: string, least = MIN_VALUE_LENGTH): void => {
    if (form.length >= least) forms.add(form);
  };
  for (const secret of [value, ...passwordsOf(value), ...tokenBehindScheme(value)]) {
    add(secret);
    add(JSON.stringify(secret).slice(1, -1));
    add(percentEncoded(secret));
    for (const quoted of shellQuotedForms(secret)) add(quoted);
    for (const encoded of base64Forms(secret)) add(encoded, MIN_PART_LENGTH);
  }
  for (const line of value.includes("\n") ? value.split(/\r?\n/u) : []) {
    if (!line.startsWith("-----")) add(line.trim(), MIN_LINE_LENGTH);
  }
  return [...forms].sort((a, b) => b.length - a.length);
}

// bash prints a value between double quotes for 'export -p' and 'declare -p', between single quotes for 'set' and a trace,
// and as $'...' when it holds a control character. dash leaves a single-quoted text for a quote with '"'"'.
function shellQuotedForms(secret: string): readonly string[] {
  return [
    secret.replace(/[\\"$`]/gu, String.raw`\$&`),
    secret.replaceAll("'", String.raw`'\''`),
    secret.replaceAll("'", "'\"'\"'"),
    secret.replace(/[\\']/gu, String.raw`\$&`).replaceAll("\n", String.raw`\n`).replaceAll("\t", String.raw`\t`).replaceAll("\r", String.raw`\r`),
  ];
}

const AUTH_SCHEME = /^(?:Bearer|Basic|Token)\s+(\S+)$/iu;

function tokenBehindScheme(value: string): readonly string[] {
  const token = AUTH_SCHEME.exec(value)?.[1];
  return token !== undefined && holdsSecret(token, false) ? [token] : [];
}

export function passwordsOf(value: string): readonly string[] {
  if (!value.includes("://") || !value.includes("@")) return [];
  const password = addressPassword(value);
  return [password, percentDecoded(password)].filter((part) => holdsSecret(part, false));
}

function addressPassword(address: string): string {
  try {
    return new URL(address).password;
  } catch {
    // MongoDB takes an address with several hosts, which URL refuses.
    const [authority = ""] = address.slice(address.indexOf("://") + 3).split(/[/?#]/u, 1);
    const login = authority.slice(0, Math.max(0, authority.lastIndexOf("@")));
    return login.includes(":") ? login.slice(login.indexOf(":") + 1) : "";
  }
}

function percentDecoded(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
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
  const forms = [whole, whole.replace(/={1,2}$/u, "")];
  for (const shift of [0, 1, 2]) {
    const encoded = Buffer.concat([Buffer.alloc(shift), bytes]).toString("base64");
    forms.push(encoded.slice(Math.ceil((shift * 8) / 6), Math.floor(((shift + bytes.length) * 8) / 6)));
  }
  return [...forms, ...forms.map((form) => form.replaceAll("+", "-").replaceAll("/", "_"))];
}
