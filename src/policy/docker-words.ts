import { basename } from "node:path";

import { type CommandWords, extractCommandWords } from "./commands.ts";
import { prepareShellHeredocs } from "./heredocs.ts";
import { isInsideSingleQuotes } from "./paths.ts";
import { isSecretEnvName } from "./secret-env.ts";
import { declaredSecretNames } from "./secret-values.ts";

type Environment = Readonly<Record<string, string | undefined>>;

const DOCKER_COMMANDS: ReadonlySet<string> = new Set(["docker", "docker-compose"]);
const REFERENCE = /(?<!\\)\$(?:([A-Za-z_]\w*)|\{([A-Za-z_]\w*)(?::?-([^{}$`"'\s]*))?\})/gu;
// Text that means the same inside and outside double quotes, apart from the spaces at which the shell splits a word.
const PLAIN_TEXT = /^(?:\$\(pwd\)|~(?=\/|$))?[\p{L}\p{N}@%+=:,./_ \t-]*$/u;
const ASSIGNMENT = /^([A-Za-z_]\w*)=(.*)$/su;
const SETTERS: ReadonlySet<string> = new Set(["export", "declare", "typeset", "local", "readonly", "read", "mapfile", "readarray", "getopts", "printf", "unset"]);

const isDockerCommand = (name = ""): boolean => DOCKER_COMMANDS.has(basename(name));

function secretNames(environment: Environment): (name: string) => boolean {
  const declared = declaredSecretNames(environment);
  return (name) => declared.has(name) || isSecretEnvName(name);
}

export function writeOutDockerWords(command: string, environment: Environment): string {
  if (!command.includes("$") || !/\bdocker\b/u.test(command)) return command;
  const words = extractCommandWords(command);
  const texts = words.segments.flatMap(({ commandName, effectiveWords }) => isDockerCommand(commandName) ? optionTexts(effectiveWords.map(({ value }) => value)) : []);
  const names = new Set(texts.flatMap((text) => [...text.matchAll(REFERENCE)].map(([, bare, braced]) => bare ?? braced ?? "")));
  if (names.size === 0) return command;
  const values = plainValues(words, names, command, environment);
  const { bodies = [] } = prepareShellHeredocs(command);
  const isText = (offset: number) => isInsideSingleQuotes(command, offset) || bodies.some(({ start, end }) => offset >= start && offset < end);
  return command.replace(REFERENCE, (reference: string, bare: string | undefined, braced: string | undefined, fallback: string | undefined, offset: number) => {
    const name = bare ?? braced ?? "";
    if (!names.has(name) || isText(offset)) return reference;
    return values.get(name) ?? (values.has(name) ? fallback : undefined) ?? reference;
  });
}

const NAMING_OPTION = /^(?:-[a-zA-Z]*e|--env|-l|--label|--name|--annotation)$/u;

function optionTexts(words: readonly string[]): readonly string[] {
  return words.filter((word, index) => /[$`]/u.test(word) && !NAMING_OPTION.test(words[index - 1] ?? "") && !/^--(?:env|label|name|annotation)=/u.test(word));
}

const entersFolder = ({ segments }: CommandWords): boolean => segments.some(({ commandName = "" }) => /^(?:cd|pushd|popd)$/u.test(commandName));

// A name with the value undefined is set nowhere.
function plainValues(words: CommandWords, names: ReadonlySet<string>, command: string, environment: Environment): ReadonlyMap<string, string | undefined> {
  const assigned = assignedValues(words);
  const isSecret = secretNames(environment);
  const values = new Map<string, string | undefined>();
  for (const name of names) {
    const found = assigned.get(name) ?? [];
    const given = name === "PWD" ? undefined : environment[name];
    if (found.length === 0 && (given === undefined || PLAIN_TEXT.test(given)) && !namesVariable(command, name) && !isSecret(name)) {
      values.set(name, name === "PWD" ? "$PWD" : given || undefined);
    }
    if (given !== undefined) continue;
    const only = solePlainAssignment(found, words);
    if (only !== undefined) values.set(name, only);
  }
  return values;
}

function solePlainAssignment(found: readonly (string | undefined)[], words: CommandWords): string | undefined {
  const [only] = found;
  if (found.length !== 1 || only === undefined || !PLAIN_TEXT.test(only)) return undefined;
  return only.startsWith("$(pwd)") && entersFolder(words) ? undefined : only;
}

function assignedValues({ segments, idleWords }: CommandWords): ReadonlyMap<string, readonly (string | undefined)[]> {
  const found = new Map<string, readonly (string | undefined)[]>();
  const add = (name: string, value: string | undefined) => found.set(name, [...found.get(name) ?? [], value]);
  const set = segments.flatMap(({ commandName = "", invocation: { words } }) => SETTERS.has(commandName) ? words.slice(1) : []);
  for (const { value } of [...idleWords, ...set]) {
    const [, name, text] = ASSIGNMENT.exec(value) ?? [];
    add(name ?? value, text);
  }
  return found;
}

// A loop, `+=`, an array and an assignment in front of a command also set a name.
function namesVariable(command: string, name: string): boolean {
  return new RegExp(String.raw`(?:^|[\s;&|("'])${name}(?:\[[^\]]*\])?\+?=|\b(?:for|select)\s+${name}\b`, "u").test(command);
}
