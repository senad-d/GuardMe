import { hasGlobWildcard } from "./sensitive-paths.ts";
import { formsOf, passwordsOf, type HiddenValue } from "./secret-values.ts";
import { shownOutputValues } from "./terraform-output.ts";
import { isRandomKey, type TerraformStateOptions } from "./terraform-state.ts";

const DATA_FILE = /\.(?:json|jsonc|json5|ya?ml|toml|ini|cfg|conf|config|properties|props|tfvars|xml|plist)$/iu;
const CODE_EXTENSION = /\.(?:[cm]?[jt]s|py|rb|php)$/iu;
const CODE_CONFIG_STEM = /(?:config(?:uration)?|settings|constants?)$/iu;
const CODE_ENV_STEM = /(?:^|[-_./])env(?:ironment(?:\.\w+)?)?$/iu;

function isCodeConfig(name: string): boolean {
  const extension = CODE_EXTENSION.exec(name);
  if (!extension) return false;
  const stem = name.slice(0, extension.index);
  return CODE_CONFIG_STEM.test(stem) || CODE_ENV_STEM.test(stem);
}
// Package managers and compilers write these files, and they hold no login.
const GENERATED_FILE = /^(?:package-lock|npm-shrinkwrap|composer\.lock|packages\.lock|tsconfig(?:\..*)?|jsconfig)\.json$|^pnpm-lock\.ya?ml$|\.(?:schema|map|min)\.json$/iu;
const TEMPLATE_PART = /(?:^|[-_.])(?:example|sample|template|dist|tpl|default)(?=[-_.]|$)/iu;

export function isConfigFile(name: string): boolean {
  return !hasGlobWildcard(name) && (DATA_FILE.test(name) || isCodeConfig(name)) && !GENERATED_FILE.test(name);
}

export function isConfigTemplate(name: string): boolean {
  return TEMPLATE_PART.test(name.replace(/\.[^.]*$/u, "")) || TEMPLATE_PART.test(name.slice(name.lastIndexOf(".")));
}

const COMPUTED_PART = /\$\{|\$\(|\{\{|\{%|<%|%\(|%\w+%|^\$\w+$|^!\w+ |\bprocess\.env\b|\bos\.environ\b|\benv\(|^ENC\[|^</u;
const PLACEHOLDERS: readonly RegExp[] = [
  /(?:^|[^a-z])(?:your|my|example|sample|placeholder|replace|insert|enter|dummy|redacted|hidden)(?=[^a-z]|$)/iu,
  /(?:^|[^a-z])(?:todo|tbd|none|null|undefined|required|optional|string)(?=[^a-z]|$)/iu,
  /(?:^|[^a-z])change[-_ ]?(?:me|this|it)(?=[^a-z]|$)/iu,
  /^your/iu,
  /changeme|x{4,}|\*{3,}|\.{3}/iu,
];
const isPlaceholder = (value: string): boolean => COMPUTED_PART.test(value) || PLACEHOLDERS.some((form) => form.test(value));

// Translations, routes, paths, hosts and names of other settings stand under names such as `resetPassword` and `accessTokenTime` too.
const PLAIN_VALUES: readonly RegExp[] = [
  /\s|[^\0-\u007f]/u,
  /^\W*[A-Za-z]+(?:[-_./:@,]+[A-Za-z]+)+\W*$/u,
  /^\W*[A-Za-z]{1,15}\W*$/u,
  /^[a-z]*(?:password|secret|token|credential|auth|login|key)[a-z]*$/iu,
  /^[.~]{0,2}\/[a-z\d]+(?:[-_./]+[a-z\d]+)*\/?(?:\?.*)?$/u,
  /^[a-z\d.-]+:\d{1,5}$/u,
];
const PLAIN_NAME_SUFFIXES = [
  /(?:time|lifetime|duration|expiration|status|required|visible|length|size|limit|strategy)s?$/iu,
  /(?:message|msg|label|title|text|hint|error|placeholder|description|html|body|icon)s?$/iu,
  /(?:route|policy|rule|regex|pattern|selector|class)s?$/iu,
];
const TEST_FOLDER = /(?:^|\/)(?:tests?|__tests__|specs?|e2e|fixtures?|__fixtures__|testdata|mocks?|__mocks__)\//iu;
const EXAMPLE_FOLDER = /(?:^|\/)(?:examples?|samples?|demos?|docs?)\//iu;

function isPlainSetting(name: string, value: string, source: string): boolean {
  if (value.includes("://")) return isPlainAddress(value);
  if (PLAIN_NAME_SUFFIXES.some((suffix) => suffix.test(name)) || !/^[\w.-]+$/u.test(name) || isPlaceholder(value) || PLAIN_VALUES.some((form) => form.test(value))) return true;
  return (TEST_FOLDER.test(source) || EXAMPLE_FOLDER.test(source)) && !isRandomKey(value);
}

function isPlainAddress(address: string): boolean {
  const passwords = passwordsOf(address);
  return passwords.length === 0 || passwords.some(isPlaceholder);
}

function quotedValueEnd(text: string, start: number, quote: string): number | undefined {
  for (let cursor = start; cursor < text.length && text[cursor] !== "\n"; cursor += 1) {
    if (text[cursor] === quote) return cursor;
    if (text[cursor] === "\\") {
      if (text[cursor + 1] === "\n") break;
      cursor += 1;
    }
  }
  return undefined;
}

function codeSettings(text: string): string {
  const names = /(["']?)([A-Za-z_][\w.-]*)\1/gu;
  const separator = /\s*(?::\s*[A-Za-z]\w*\s*=|=>|[:=])\s*(["'`])/uy;
  const settings: string[] = [];
  const asSetting = (name: string, value: string) => `${JSON.stringify(name)} = ${JSON.stringify(value)}`;
  for (let name = names.exec(text); name !== null; name = names.exec(text)) {
    separator.lastIndex = names.lastIndex;
    const opening = separator.exec(text);
    if (!opening) continue;
    const start = separator.lastIndex;
    const end = quotedValueEnd(text, start, opening[1] ?? "");
    if (end === undefined) continue;
    settings.push(asSetting(name[2] ?? "", text.slice(start, end)));
    names.lastIndex = end + 1;
  }
  for (const [, , name = "", , value = ""] of text.matchAll(/\bdefine\(\s*(["'])([\w.-]+)\1\s*,\s*(["'])((?:\\[^\n]|(?!\3)[^\\\n])*)\3/gu)) {
    settings.push(asSetting(name, value));
  }
  return settings.join("\n");
}

// TOML, YAML and INI allow single quotes, and YAML has maps on one line.
function withDoubleQuotes(text: string): string {
  return text
    .replace(/'((?:[^'"\\\n]|\\[^\n])*)'/gu, '"$1"')
    .replace(/<([\w.-]+)>([^<]*)<\/\1>/gu, (element: string, name: string, body: string) => {
      const value = body.trim();
      return value !== "" && !/["\n]/u.test(value) ? `"${name}" = "${value}"` : element;
    })
    .replace(/([{,]\s*)([\w-]+): ([^\s"'{},[\]]+)(?=\s*[,}])/gu, '$1"$2": "$3"');
}

const LOGIN_HEADER = /(?<![A-Za-z])(?:Bearer|Basic)\s+([\w.~+/-]{16,}=*)/gu;

export function configFileValues(text: string, options: TerraformStateOptions): readonly HiddenValue[] {
  const { source, folder, declared, isPlain } = options;
  const isPlainHere = (name: string, value: string): boolean => isPlainSetting(name, value, source) || isPlain?.(name, value) === true;
  const values = new Map<string, HiddenValue>();
  for (const form of isCodeConfig(source) ? [codeSettings(text)] : new Set([text, withDoubleQuotes(text)])) {
    for (const value of shownOutputValues(form, { source, folder, ...(declared ? { declared } : {}), isPlain: isPlainHere })) {
      const address = value.forms.find((shown) => shown.includes("://"));
      if (address === undefined || declared?.has(value.name) || !isPlainHere(value.name, address)) values.set(value.forms.join("\0"), value);
    }
  }
  for (const [, token = ""] of text.matchAll(LOGIN_HEADER)) {
    const forms = formsOf(token);
    if (isRandomKey(token) && !isPlainHere("authorization", token)) values.set(forms.join("\0"), { name: "authorization", source, forms });
  }
  return [...values.values()];
}
