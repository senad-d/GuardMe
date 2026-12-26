import { isGenericStoreKey, isSecretEnvName } from "./secret-env.ts";
import { formsOf, holdsSecret, storeFileValues, type HiddenValue } from "./secret-values.ts";

export const TERRAFORM_STATE_FILE = /\.tfstate(?:\.\d+)?(?:\.backup)?$/u;

const MAX_STATE_DEPTH = 24;
const MAX_STATE_VALUES = 8192;

export interface TerraformStateOptions {
  readonly source: string;
  readonly folder: string;
  readonly declared?: ReadonlySet<string>;
  readonly isPlain?: (name: string, value: string) => boolean;
}

type Fields = Readonly<Record<string, unknown>>;
type StateValue<T> = (name: string, value: T) => void;

export interface StateValues {
  readonly addMarked: StateValue<unknown>;
  readonly addNamed: (name: string, value: string, shown?: readonly string[]) => void;
  readonly found: () => readonly HiddenValue[];
}

export const isFields = (value: unknown): value is Fields => typeof value === "object" && value !== null && !Array.isArray(value);
const listOf = (value: unknown): readonly unknown[] => Array.isArray(value) ? value : [];

export function terraformStateValues(text: string, options: TerraformStateOptions): readonly HiddenValue[] {
  const state = parsed(text);
  if (!isFields(state)) return [];
  const { addMarked, addNamed, found } = collectStateValues(options);
  inspectOutputs(state.outputs, addMarked, addNamed);
  inspectResources(listOf(state.resources), addMarked, addNamed);
  return [...found(), ...backendValues(state.backend, options)];
}

export function collectStateValues({ source, folder, declared = new Set(), isPlain }: TerraformStateOptions): StateValues {
  const found = new Map<string, HiddenValue>();
  const add = (name: string, value: string, shown: readonly string[] = []): void => {
    if (found.size < MAX_STATE_VALUES && !found.has(value)) found.set(value, { name, source, forms: [...new Set([...shown, ...stateForms(value)])] });
  };
  const addMarked = (name: string, value: unknown, depth = 0): void => {
    if (typeof value === "string") {
      if (!isAddress(value) && (depth === 0 || !isPlainPart(value)) && holdsSecret(value, declared.has(name), folder)) add(name, value);
    } else if (depth < MAX_STATE_DEPTH && Array.isArray(value)) {
      for (const item of value) addMarked(name, item, depth + 1);
    } else if (depth < MAX_STATE_DEPTH && isFields(value)) {
      for (const [key, item] of Object.entries(value)) addMarked(key, item, depth + 1);
    }
  };
  const keys: HiddenValue[] = [];
  const addNamed = (name: string, value: string, shown?: readonly string[]): void => {
    if (value.includes("PRIVATE KEY-----")) keys.push(...storeFileValues(value, { source, folder }).filter((found) => found.name === "private-key"));
    if (declared.has(name) ? holdsSecret(value, true, folder) : isStateSecret(name, value) && holdsSecret(value, false, folder) && !isPlain?.(name, value)) add(name, value, shown);
  };
  return { addMarked: (name, value) => addMarked(name, value), addNamed, found: () => [...found.values(), ...keys] };
}

// `terraform init` writes the settings of the backend, with the credentials given to it, into the state file below `.terraform`.
// The `key` of a backend is the path of the state in its bucket.
function backendValues(backend: unknown, options: TerraformStateOptions): readonly HiddenValue[] {
  if (!isFields(backend) || !isFields(backend.config)) return [];
  const { key: _key, ...config } = backend.config;
  return storeFileValues(JSON.stringify(config), options);
}

function inspectOutputs(outputs: unknown, addMarked: StateValue<unknown>, addNamed: StateValue<string>): void {
  if (!isFields(outputs)) return;
  for (const [name, output] of Object.entries(outputs)) {
    if (!isFields(output)) continue;
    if (output.sensitive === true) addMarked(name, output.value);
    walk(output.value, name, 0, addNamed);
  }
}

function inspectResources(resources: readonly unknown[], addMarked: StateValue<unknown>, addNamed: StateValue<string>): void {
  for (const resource of resources) {
    if (!isFields(resource)) continue;
    for (const instance of listOf(resource.instances)) {
      if (!isFields(instance) || !isFields(instance.attributes)) continue;
      const { attributes } = instance;
      const name = implicitlySensitiveAttribute(resource.type, attributes);
      if (name) addMarked(name, attributes[name]);
      for (const path of listOf(instance.sensitive_attributes)) addMarked(...markedPlace(attributes, listOf(path)));
      walk(attributes, "", 0, addNamed);
    }
  }
}

function implicitlySensitiveAttribute(resourceType: unknown, attributes: Fields): string | undefined {
  if (resourceType === "random_password") return "result";
  if (resourceType === "aws_ssm_parameter" && attributes.type === "SecureString") return "value";
  return undefined;
}

export function parsed(text: string): unknown {
  if (!/^\s*[[{]/u.test(text)) return undefined;
  try {
    return JSON.parse(text) as unknown;
  } catch {
    return undefined;
  }
}

// The lines of a policy or another JSON text stand in many files, so only the whole text counts. The names in it are read on their own.
function stateForms(value: string): readonly string[] {
  if (!value.includes("\n") || parsed(value) === undefined) return formsOf(value);
  const lines = new Set(value.split("\n").map((line) => line.trim()));
  return formsOf(value).filter((form) => !lines.has(form));
}

// A marked map or list also holds regions, user names and hosts, which stand in many results.
const SHORT_NAME = /^(?=.{1,15}$)[a-z\d]+(?:[-_.][a-z\d]+)*$/u;
const HOST = /^(?:[a-z][a-z\d+.-]*:\/\/)?[a-z\d-]+(?:\.[a-z\d-]+)+(?::\d+)?\/?$/u;
const isPlainPart = (value: string): boolean => SHORT_NAME.test(value) || HOST.test(value);

const isAddress = (value: string): boolean => value.startsWith("arn:");
const isVariableName = (name: string): boolean => /^[A-Z][A-Z0-9_]*$/u.test(name);
export function isRandomKey(value: string): boolean {
  return /^[\da-f]{32,}$/u.test(value) ||
    (/^[\w+/=-]{16,}$/u.test(value) && /\d/u.test(value) && /[a-z]/u.test(value) && /[A-Z]/u.test(value));
}

// The condition key of a policy holds a colon (`token.actions.githubusercontent.com:aud`), and its value is public. So is a fingerprint.
const PUBLIC_FINGERPRINT = /fingerprint$/iu;

// Providers put a reference under many of these names: `secret = "db-password"` names a secret of Google, `private_dns_zone_ids` lists ids of Azure.
const REFERENCE_WORD = /^[a-z]{1,15}\d{0,3}$/u;
const REFERENCE_NUMBER = /^(?:\d{1,3}|20\d\d)$/u;

function referenceWords(value: string): boolean {
  const [first = "", ...rest] = value.replace(/^\//u, "").split(/[-_./:]+/u);
  return REFERENCE_WORD.test(first) && rest.length > 0 && rest.every((word) => REFERENCE_WORD.test(word) || REFERENCE_NUMBER.test(word));
}
const SENTENCE = /^[A-Za-z]{1,15}(?: [A-Za-z]{1,15})+$/u;
const IP_RANGE = /^\d{1,3}(?:\.\d{1,3}){3}(?:\/\d{1,2})?$/u;
const RESOURCE_ID = /^\/?(?:subscriptions|projects|organizations|folders)\/[^/\s]+\/[^\s]+$/u;
const NUMBER_OR_DURATION = /^(?:\d{1,12}|(?:\d+(?:\.\d+)?(?:ms|[smhd]))+)$/u;
const TIME = /^\d{4}-\d\d-\d\dT[\d:.]+(?:Z|[+-]\d\d:\d\d)$/u;
const CREDENTIAL_SUFFIXES = [
  /(?:pass(?:word|wd|phrase)?|pwd|token|credentials?|creds|auth|jwt|cookie|_pat)$/iu,
  /secret(?:_?(?:string|data|value|key(?:_?base)?))?$/iu,
  /(?:api|access|encryption|master|private|signing)_?key$/iu,
];
const HOLDS_REFERENCE = /(?:^|\/[\w-]*|(?:existing|tls|ssl|pull|kubernetes|k8s|vault)[_-]?)secret$/iu;
const PASSWORD_PLURAL = /(?<=password)s$/iu;
const DEPLOYMENT_SUFFIX = /(?<=.)[_-](?:v?\d+|dev|test|staging|prod(?:uction)?|old|new|current|previous)$/iu;

const namesCredential = (name: string): boolean => CREDENTIAL_SUFFIXES.some((suffix) => suffix.test(name)) && !HOLDS_REFERENCE.test(name);

function isReference(name: string, value: string): boolean {
  if (namesCredential(name)) return false;
  return referenceWords(value === value.toUpperCase() ? value.toLowerCase() : value) || [SENTENCE, IP_RANGE, RESOURCE_ID, NUMBER_OR_DURATION, TIME].some((form) => form.test(value));
}

// Terraform names many plain values a key: the key of an S3 object, of a table and of a route. A `private_ip` or `private_dns` is an address.
function isStateSecret(givenName: string, value: string): boolean {
  const suffix = PASSWORD_PLURAL.test(givenName) ? PASSWORD_PLURAL : DEPLOYMENT_SUFFIX;
  const name = givenName.replace(suffix, "");
  if (value.startsWith("@Microsoft.KeyVault(") || name.includes(":") || PUBLIC_FINGERPRINT.test(name) || (isGenericStoreKey(name) && !namesCredential(name)) || !isSecretEnvName(name) || isAddress(value) || isReference(name, value)) return false;
  if (isSecretEnvName(withoutGenericKeyWords(name))) return true;
  if (isVariableName(name) && namesCredential(name)) return true;
  return ((isVariableName(name) && isSecretEnvName(name.replace(/private(?!_?key)/giu, ""))) || isRandomKey(value)) && !referenceWords(value.toLowerCase());
}

function withoutGenericKeyWords(name: string): string {
  return name.replace(/_?(?:keys?|private(?!_?key))(?=_|$)/giu, (word: string, start: number) => {
    if (name[start + word.length] === "_" || !/^_?keys?$/iu.test(word)) return "";
    const keyStart = word.startsWith("_") ? start + 1 : start;
    return /api_?$/iu.test(name.slice(Math.max(0, keyStart - 4), keyStart)) ? word : "";
  });
}

export function walk(value: unknown, name: string, depth: number, found: StateValue<string>): void {
  if (depth >= MAX_STATE_DEPTH) return;
  if (typeof value === "string") {
    found(name, value);
    const inner = parsed(value);
    if (inner !== undefined) walk(inner, name, depth + 1, found);
  } else if (Array.isArray(value)) {
    for (const item of value) walk(item, name, depth + 1, found);
  } else if (isFields(value)) {
    const name = value.name ?? value.key;
    const shown = value.value ?? value.insecure_value ?? value.text;
    if (typeof name === "string" && typeof shown === "string") found(name, shown);
    for (const [key, item] of Object.entries(value)) walk(item, key, depth + 1, found);
  }
}

// Terraform stores a value of a dynamic type as `{ value, type }`, and its path leaves that step out.
function markedPlace(attributes: Fields, path: readonly unknown[]): readonly [name: string, value: unknown] {
  let name = "";
  let place: unknown = attributes;
  for (const step of path) {
    if (!isFields(step)) return ["", undefined];
    const key = isFields(step.value) ? step.value.value : step.value;
    if (typeof key !== "string" && typeof key !== "number") return ["", undefined];
    if (typeof key === "string") name = key;
    place = stateChild(unwrapped(place), key);
  }
  return [name, unwrapped(place)];
}

function stateChild(value: unknown, key: string | number): unknown {
  if (Array.isArray(value) && typeof key === "number") return value[key];
  const field = String(key);
  return isFields(value) && Object.hasOwn(value, field) ? value[field] : undefined;
}

function unwrapped(value: unknown): unknown {
  return isFields(value) && Object.keys(value).length === 2 && "value" in value && "type" in value ? value.value : value;
}
