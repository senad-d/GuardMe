import { basename } from "node:path";

import { extractCommandWords, type CommandWords, type ExecutableCommandSegment } from "./commands.ts";
import { curlShowsRequest } from "./curl.ts";
import type { ShellWord } from "./shell-words.ts";

export interface SecretPrint {
  readonly name: string;
  readonly printer: string;
  readonly source?: string;
  readonly way?: "trace" | "request";
}

const SECRET_PARTS: ReadonlySet<string> = new Set([
  "KEY", "KEYS", "APIKEY", "TOKEN", "TOKENS", "SECRET", "SECRETS", "PASSWORD", "PASSWD", "PASSPHRASE", "PASS", "PWD", "PAT",
  "SSHPASS", "DBPASS", "SECRETKEY", "ACCESSKEY", "PRIVATEKEY",
  "CREDENTIAL", "CREDENTIALS", "CREDS", "AUTH", "COOKIE", "COOKIES", "JWT", "BEARER", "PRIVATE", "DSN",
]);
const PLAIN_ENDINGS: ReadonlySet<string> = new Set([
  "PATH", "FILE", "DIR", "ID", "NAME", "HOST", "PORT", "REGION", "VERSION", "ENABLED", "TYPE", "TTL", "EXPIRY", "EXPIRES", "COUNT", "LENGTH",
  "SOCK", "SOCKET", "ENDPOINT", "ALGORITHM", "ALG", "FORMAT", "MODE", "STORE", "LOCATION", "HELPER", "PROVIDER", "DOMAIN", "HEADER", "PREFIX", "URL", "URI", "FIELD",
]);
const SERVICE_PARTS: ReadonlySet<string> = new Set([
  "DATABASE", "DB", "POSTGRES", "POSTGRESQL", "PG", "MYSQL", "MARIADB", "MONGO", "MONGODB", "REDIS", "AMQP", "RABBITMQ", "BROKER", "CONNECTION",
]);
const ADDRESS_ENDINGS: ReadonlySet<string> = new Set(["URL", "URI", "DSN", "STRING"]);
const KEY_PARTS: ReadonlySet<string> = new Set(["KEY", "KEYS"]);
const PUBLIC_KEY_KINDS: ReadonlySet<string> = new Set(["PROJECT", "PUBLIC", "PUBLISHABLE", "SITE", "ANON"]);
// Next.js, Nuxt, Expo, Vite, Create React App, SvelteKit and Gatsby put a variable with one of these prefixes into the code that a browser gets.
const PUBLIC_PREFIXES: readonly string[] = ["NEXT_PUBLIC_", "NUXT_PUBLIC_", "EXPO_PUBLIC_", "VITE_", "REACT_APP_", "PUBLIC_", "GATSBY_"];

const HARMLESS_NAMES: ReadonlySet<string> = new Set([
  "PATH", "HOME", "USER", "USERNAME", "LOGNAME", "SHELL", "PWD", "OLDPWD", "TMPDIR", "TMP", "TEMP", "LANG", "LANGUAGE", "TERM", "COLORTERM", "TERM_PROGRAM", "EDITOR", "VISUAL",
  "PAGER", "TZ", "HOSTNAME", "SHLVL", "_", "CI", "NODE_ENV", "DISPLAY", "COLUMNS", "LINES",
]);
const HARMLESS_PREFIXES: readonly string[] = ["LC_", "XDG_", "PI_", "GUARDME_"];
const ADDRESS_OR_HEADER_ENDINGS: ReadonlySet<string> = new Set(["URL", "URI", "ENDPOINT", "HEADER"]);

export function isHarmlessEnvName(name: string): boolean {
  if (isSecretEnvName(name)) return false;
  const upper = name.toUpperCase();
  if (HARMLESS_NAMES.has(upper)) return true;
  const parts = upper.split("_").filter(Boolean);
  if (parts.some((part) => SECRET_PARTS.has(part))) return false;
  const last = parts.at(-1) ?? "";
  return HARMLESS_PREFIXES.some((prefix) => upper.startsWith(prefix)) || (PLAIN_ENDINGS.has(last) && !ADDRESS_OR_HEADER_ENDINGS.has(last));
}

const WHOLE_STORE_KEYS: ReadonlySet<string> = new Set(["ACCESS", "REFRESH"]);
const LONG_SECRET_WORDS: readonly string[] = [...SECRET_PARTS].filter((word) => word.length >= 5);

function nameParts(name: string): readonly string[] {
  return name.replace(/([a-z0-9])([A-Z])/gu, "$1_$2")
    .replace(/(?<=[A-Z])(?=[A-Z][a-z])/gu, "_")
    .toUpperCase().split(/[^A-Z0-9]+/u).filter(Boolean);
}

export function isStoreKeyName(key: string): boolean {
  if (isSecretEnvName(key)) return true;
  const parts = nameParts(key);
  if (PLAIN_ENDINGS.has(parts.at(-1) ?? "")) return false;
  return (parts.length === 1 && WHOLE_STORE_KEYS.has(parts[0] ?? "")) || parts.includes("AUTHORIZATION");
}

const GENERIC_STORE_KEYS: ReadonlySet<string> = new Set(["KEY", "KEYS", "AUTH", "PASS", "ACCESS", "REFRESH"]);

export function isGenericStoreKey(key: string): boolean {
  return GENERIC_STORE_KEYS.has(key.toUpperCase());
}

export function isSecretEnvName(name: string): boolean {
  if (name === "PWD" || name === "OLDPWD") return false;
  const upper = name.toUpperCase();
  if (PUBLIC_PREFIXES.some((prefix) => upper.startsWith(prefix))) return false;
  const parts = nameParts(name);
  const last = parts.at(-1) ?? "";
  if (ADDRESS_ENDINGS.has(last) && parts.some((part) => SERVICE_PARTS.has(part))) return true;
  const isPublicKey = (part: string, index: number): boolean => KEY_PARTS.has(part) && PUBLIC_KEY_KINDS.has(parts[index - 1] ?? "");
  const endsInSecretWord = (part: string): boolean => LONG_SECRET_WORDS.some((word) => part.endsWith(word));
  return !PLAIN_ENDINGS.has(last) && parts.some((part, index) => (SECRET_PARTS.has(part) || endsInSecretWord(part)) && !isPublicKey(part, index));
}

const PRINTERS: ReadonlySet<string> = new Set(["echo", "printf", "print"]);
const FILTERS: ReadonlySet<string> = new Set([
  "awk", "base32", "base64", "bat", "cat", "column", "cut", "fmt", "fold", "grep", "ggrep", "head", "hexdump", "jq", "less", "more", "nl", "od", "paste",
  "rev", "rg", "sed", "sort", "strings", "tac", "tail", "tee", "tr", "uniq", "xargs", "xxd", "yq",
]);
const SHOWN_TARGETS: ReadonlySet<string> = new Set(["/dev/stdout", "/dev/stderr", "/dev/tty", "/dev/fd/1", "/dev/fd/2"]);
const REFERENCE = /\$(?:([A-Za-z_]\w*)|\{(!?)([A-Za-z_]\w*)([^}]*)\})/gu;
const ASSIGNMENT = /^([A-Za-z_]\w*)\+?=(.*)$/su;
const DECLARERS: ReadonlySet<string> = new Set(["export", "local", "declare", "typeset", "readonly"]);
const READERS: ReadonlySet<string> = new Set(["read", "mapfile", "readarray"]);
const SHELLS: ReadonlySet<string> = new Set(["bash", "sh", "zsh", "dash", "ksh"]);
const verboseFlag = (args: readonly string[]): boolean => args.some((arg) => /^(?:-v+|--verbose)$/u.test(arg));
const REQUEST_PRINTERS: ReadonlyMap<string, (args: readonly string[]) => boolean> = new Map([
  ["curl", curlShowsRequest],
  ["wget", (args: readonly string[]) => args.some((arg) => arg === "-d" || arg === "--debug")],
  ["http", verboseFlag],
  ["https", verboseFlag],
  ["xh", verboseFlag],
]);

export const SECRET_VARIABLES_ENV = "GUARDME_SECRET_VARIABLES";

export function printedSecretVariable(command: string, environment: Readonly<Record<string, string | undefined>>, startedBy?: string): SecretPrint | undefined {
  const declared = new Set((environment[SECRET_VARIABLES_ENV] ?? "").split(/[\s,]+/u).filter(Boolean));
  const inherited = Object.keys(environment).filter((name) => environment[name] && (declared.has(name) || isSecretEnvName(name)));
  if (inherited.length === 0) return undefined;
  const words = extractCommandWords(command);
  const carried = carriedSecrets(command, words, inherited);
  if (carried.size === 0) return undefined;
  const found = (name: string, printer: string, way?: SecretPrint["way"]): SecretPrint => {
    const source = carried.get(name);
    return { name, printer, ...(source && source !== name ? { source } : {}), ...(way ? { way } : {}) };
  };
  const carriedIn = (shown: readonly ShellWord[]): string | undefined => shown.flatMap((word) => expandedNames(word, words)).find((name) => carried.has(name));

  const tracer = startedBy ?? words.segments.map(tracing).find(Boolean);
  const traced = tracer ? carriedIn([...words.idleWords, ...words.segments.flatMap(wordsOf)]) : undefined;
  if (tracer && traced) return found(traced, tracer, "trace");

  for (const [index, segment] of words.segments.entries()) {
    const printer = basename(segment.argv[0] ?? "");
    const next = words.segments[index + 1];
    const receiver = next?.piped ? basename(next.argv[0] ?? "") : undefined;
    const shown = receiver === undefined ? !writesToFile(segment) : FILTERS.has(receiver);
    const printed = PRINTERS.has(printer) && shown && !segment.argv[1]?.startsWith("-v") ? segment.effectiveWords.slice(1) : [];
    const fed = FILTERS.has(printer) ? segment.invocation.redirects.filter(({ operator }) => operator.endsWith("<<<")).map(({ target }) => target) : [];
    const printsNames = printer === "printenv" || (/^(?:declare|typeset)$/u.test(printer) && segment.argv.some((arg) => /^-\w*p/u.test(arg)));
    const named = printsNames ? segment.argv.slice(1).find((arg) => carried.has(arg)) : undefined;
    const name = named ?? carriedIn([...printed, ...fed]);
    if (name) return found(name, printer);
    const sent = REQUEST_PRINTERS.get(printer)?.(segment.argv.slice(1)) ? carriedIn(wordsOf(segment)) : undefined;
    if (sent) return found(sent, printer, "request");
  }
  return undefined;
}

export function secretPrintReason({ name, printer, source, way }: SecretPrint): string {
  const named = source ? `$${name}, which this call sets from $${source}, a variable named like a secret` : `$${name}, which is named like a secret`;
  const secret = source ?? name;
  if (way === "trace") {
    return `'${printer}' makes the shell print each command with its values, here the value of ${named}, and what a tool prints goes to the model. ` +
      `Leave tracing off in a call that uses $${secret}.`;
  }
  if (way === "request") {
    return `'${printer}' is set to print the request it sends, here with the value of ${named}, and what a tool prints goes to the model. ` +
      `Run it without the verbose option. With curl, '-sS -o /dev/null -w "%{http_code}"' shows the status.`;
  }
  return `'${printer}' would print the value of ${named}, and what a tool prints goes to the model. ` +
    `Test it without printing: [ -n "$${secret}" ] && echo set, or \${${secret}:+set}.`;
}

function carriedSecrets(command: string, words: CommandWords, inherited: readonly string[]): ReadonlyMap<string, string> {
  const carried = new Map<string, string>();
  for (const name of inherited) if (!assignedIn(command, name)) carried.set(name, name);
  const sourceOf = (values: readonly ShellWord[]): string | undefined => {
    const name = values.flatMap((word) => expandedNames({ ...word, value: outsideSubstitutions(word.value) }, words)).find((used) => carried.has(used) || inherited.includes(used));
    return name === undefined ? undefined : carried.get(name) ?? name;
  };
  const copies = (): readonly (readonly [string, string | undefined])[] => [
    ...words.idleWords.flatMap((word) => assignmentOf(word, sourceOf)),
    ...loopsOf(words.idleWords).map(([name, list]) => [name, sourceOf(list)] as const),
    ...words.segments.flatMap((segment) => {
      const [first, ...rest] = segment.effectiveWords;
      const name = basename(first?.value ?? "");
      if (DECLARERS.has(name)) {
        const reference = rest.some(({ value }) => /^-\w*n/u.test(value));
        return rest.flatMap((word) => assignmentOf(word, sourceOf, reference ? carried : undefined));
      }
      const operands = rest.filter(({ value }) => !value.startsWith("-")).map(({ value }) => value);
      if (name === "printf" && rest[0]?.value === "-v") return [[rest[1]?.value ?? "", sourceOf(rest.slice(2))] as const];
      if (READERS.has(name)) {
        const fed = sourceOf(segment.invocation.redirects.filter(({ operator }) => operator.endsWith("<<<")).map(({ target }) => target));
        return operands.map((operand) => [operand, fed] as const);
      }
      return [];
    }),
  ];
  for (let round = 0; round < 4; round += 1) {
    const before = carried.size;
    for (const [name, source] of copies()) if (source && name && !carried.has(name)) carried.set(name, source);
    if (carried.size === before) break;
  }
  return carried;
}

function assignmentOf(
  word: ShellWord,
  sourceOf: (values: readonly ShellWord[]) => string | undefined,
  references?: ReadonlyMap<string, string>,
): readonly (readonly [string, string | undefined])[] {
  const [, name, value] = ASSIGNMENT.exec(word.value) ?? [];
  if (name === undefined) return [];
  return [[name, references?.get(value ?? "") ?? sourceOf([word])]];
}

function outsideSubstitutions(text: string): string {
  let kept = "";
  let depth = 0;
  let backticks = false;
  for (let index = 0; index < text.length; index += 1) {
    const char = text[index] ?? "";
    if (char === "\\") {
      if (depth === 0 && !backticks) kept += text.slice(index, index + 2);
      index += 1;
    } else if (char === "`") {
      backticks = !backticks;
    } else if (!backticks && depth === 0 && char === "$" && text[index + 1] === "(" && text[index + 2] !== "(") {
      depth = 1;
      index += 1;
    } else if (depth > 0) {
      depth += char === "(" ? 1 : char === ")" ? -1 : 0;
    } else if (!backticks) {
      kept += char;
    }
  }
  return kept;
}

function loopsOf(idleWords: readonly ShellWord[]): readonly (readonly [string, readonly ShellWord[]])[] {
  const loops: (readonly [string, readonly ShellWord[]])[] = [];
  for (const [index, word] of idleWords.entries()) {
    if (word.dynamic || !/^(?:for|select)$/u.test(word.value) || idleWords[index + 2]?.value !== "in") continue;
    const rest = idleWords.slice(index + 3);
    const end = rest.findIndex(({ value, dynamic }) => !dynamic && /^(?:for|select)$/u.test(value));
    loops.push([idleWords[index + 1]?.value ?? "", end < 0 ? rest : rest.slice(0, end)]);
  }
  return loops;
}

function wordsOf(segment: ExecutableCommandSegment): readonly ShellWord[] {
  return [...segment.invocation.words, ...segment.invocation.redirects.map(({ target }) => target)];
}

const SHELL_VALUE_OPTIONS = /^(?:[-+][A-Za-z]*[oO]|--rcfile|--init-file)$/u;

function tracing(segment: ExecutableCommandSegment): string | undefined {
  const [first, ...rest] = segment.effectiveWords.map(({ value }) => value);
  return shellTracing(basename(first ?? ""), rest);
}

function shellTracing(name: string, args: readonly string[]): string | undefined {
  if (name !== "set" && !SHELLS.has(name)) return undefined;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (!/^[-+]/u.test(arg) || arg === "--" || arg === "-") return undefined;
    if (/^-[A-Za-z]*o$/u.test(arg) && args[index + 1] === "xtrace") return `${name} -o xtrace`;
    if (/^-[A-Za-z]+$/u.test(arg) && arg.includes("x")) return `${name} -x`;
    if (SHELL_VALUE_OPTIONS.test(arg)) index += 1;
  }
  return undefined;
}

export function scriptTracing(invocation: string, content: string): string | undefined {
  const shells = extractCommandWords(invocation).segments.filter(({ effectiveWords }) => /^(?:bash|sh|zsh|dash|ksh|source|\.)$/u.test(basename(effectiveWords[0]?.value ?? "")));
  if (shells.length > 0) return shells.map(tracing).find(Boolean);
  const [, shell, options = ""] = /^#!\s*\S*?(?:env\s+(?:-S\s+)?)?(?:\S*\/)?(bash|sh|zsh|dash|ksh)\b([^\n]*)/u.exec(content) ?? [];
  return shell ? shellTracing(shell, options.trim().split(/\s+/u).filter(Boolean)) : undefined;
}

function expandedNames({ value, dynamic }: ShellWord, words: CommandWords): readonly string[] {
  if (!dynamic) return [];
  return [...value.matchAll(REFERENCE)].flatMap(([, plain, indirect, braced, rest = ""]) => {
    if (plain) return [plain];
    if (indirect) return namedBy(braced ?? "", words);
    return braced && !/^:?\+/u.test(rest) ? [braced] : [];
  });
}

function namedBy(variable: string, { idleWords }: CommandWords): readonly string[] {
  return idleWords.flatMap(({ value, dynamic }) => {
    const [, name, text] = ASSIGNMENT.exec(value) ?? [];
    return !dynamic && name === variable && text !== undefined ? [text] : [];
  });
}

function writesToFile(segment: ExecutableCommandSegment): boolean {
  return segment.invocation.redirects.some(({ operator, target }) =>
    /^(?:1?>[>|]?|&>>?)$/u.test(operator) && !SHOWN_TARGETS.has(target.value));
}

function assignedIn(command: string, name: string): boolean {
  const set = new RegExp(String.raw`(?:^|[\s;&|({])${name}(?:\+)?=|\b(?:for|select)\s+${name}\b|\b(?:read|mapfile|readarray|getopts)\b[^;&|\n]*\b${name}\b`, "u");
  return set.test(command);
}

const STATE_TOOLS: ReadonlySet<string> = new Set(["terraform", "tofu", "terragrunt"]);

export function consoleExpressionReason(command: string): string | undefined {
  if (!command.includes("console")) return undefined;
  const { segments } = extractCommandWords(command);
  for (const [index, segment] of segments.entries()) {
    const [first, ...rest] = segment.effectiveWords.map(({ value }) => value);
    const tool = basename(first ?? "");
    const operands = rest.filter((value) => !value.startsWith("-"));
    if (!STATE_TOOLS.has(tool) || (tool === "terragrunt" ? !operands.includes("console") : operands[0] !== "console")) continue;
    const feeder = segment.piped ? segments[index - 1] : undefined;
    const typed = feeder && PRINTERS.has(basename(feeder.argv[0] ?? ""))
      ? feeder.effectiveWords.slice(1)
      : segment.invocation.redirects.filter(({ operator }) => operator.endsWith("<<<")).map(({ target }) => target);
    if (typed.length === 0 || typed.some(({ dynamic }) => dynamic)) {
      return `'${tool} console' reads its expressions from a place GuardMe does not see, and an expression can print a value that ${tool} keeps hidden. ` +
        `Pass the expression as text in the call: echo 'EXPRESSION' | ${tool} console.`;
    }
    if (typed.some(({ value }) => /\bnonsensitive\b/u.test(value))) {
      return `'nonsensitive' in a '${tool} console' expression prints a value that ${tool} marks as sensitive.`;
    }
  }
  return undefined;
}
