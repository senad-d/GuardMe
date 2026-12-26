import { readdir, readFile, stat } from "node:fs/promises";
import { basename, join, resolve } from "node:path";

import { extractCommandWords, type ExecutableCommandSegment } from "./commands.ts";
import { commandArguments } from "./global-options.ts";
import type { NormalizePolicyPathOptions } from "./paths.ts";
import { STATE_TOOLS, isSecretEnvName, writesToFile } from "./secret-env.ts";
import type { HiddenValue } from "./secret-values.ts";
import { segmentFolders } from "./shell-target-facts.ts";
import { collectStateValues, isRandomKey, parsed, type TerraformStateOptions } from "./terraform-state.ts";

// `terraform output -raw NAME` and a filter behind `-json` print a value without its name, so the call has to give the name.
export interface BareOutput {
  readonly names: readonly string[];
  readonly folders: readonly string[];
  readonly namesUnknown: boolean;
  readonly alone: boolean;
}

const PRINTS_LITTLE: ReadonlySet<string> = new Set(["cd", "export", "set", "echo", "printf", "true", ":", "sleep"]);
const IDENTIFIER = /[A-Za-z_][\w-]*/gu;
const FIELD_OF_FILTER = /(?<=[."'[])[A-Za-z_][\w-]*/gu;

export function bareOutput(command: string, place: NormalizePolicyPathOptions): BareOutput | undefined {
  if (!/\b(?:output|show|console|pull)\b/u.test(command)) return undefined;
  const words = extractCommandWords(command);
  const segments = words.segments.filter(({ sourceKind }) => sourceKind === "top-level" || sourceKind === "pipeline" || sourceKind === "shell-wrapper");
  const found: Omit<BareOutput, "alone">[] = [];
  const own = new Set<ExecutableCommandSegment>();
  for (const [at, segment] of segments.entries()) {
    const [first = "", ...args] = segment.argv;
    const tool = basename(first);
    if (!STATE_TOOLS.has(tool)) continue;
    let end = at + 1;
    while (segments[end]?.piped) end += 1;
    const filters = segments.slice(at + 1, end);
    for (const member of [segment, ...filters]) own.add(member);
    if (writesToFile(filters.at(-1) ?? segment)) continue;
    const named = namesPrinted(tool, args, filters, segment, segment.piped ? segments[at - 1] : undefined);
    if (!named) continue;
    const folder = args.map((arg) => /^-chdir=(.+)$/u.exec(arg)?.[1]).find(Boolean) ?? ".";
    found.push({ ...named, folders: segmentFolders(words, segment.segmentId, place).map((base) => resolve(base, folder)) });
  }
  if (found.length === 0) return undefined;
  return {
    names: found.flatMap(({ names }) => names),
    folders: [...new Set(found.flatMap(({ folders }) => folders))],
    namesUnknown: found.some(({ namesUnknown }) => namesUnknown),
    alone: segments.every((segment) => own.has(segment) || PRINTS_LITTLE.has(basename(segment.argv[0] ?? ""))),
  };
}

function namesPrinted(
  tool: string, args: readonly string[], filters: readonly ExecutableCommandSegment[], { invocation }: ExecutableCommandSegment, feeder: ExecutableCommandSegment | undefined,
): Pick<BareOutput, "names" | "namesUnknown"> | undefined {
  const words = tool === "terragrunt" ? args.slice(Math.max(0, args.findIndex((arg) => /^(?:output|show|console|state)$/u.test(arg)))) : commandArguments(tool, args);
  const [command, ...rest] = words;
  const isJson = rest.some((arg) => /^--?json$/u.test(arg));
  const filtered = filters.flatMap(({ argv }) => argv.slice(1)).flatMap((word) => [...` ${word}`.matchAll(FIELD_OF_FILTER), ...`'${word}`.matchAll(/^'[A-Za-z_][\w-]*$/gu)]).map(([name]) => name.replace("'", ""));
  if (command === "output") {
    const operands = rest.filter((arg) => !arg.startsWith("-"));
    if (operands.length > 0) return { names: operands, namesUnknown: false };
    return isJson && filters.length > 0 ? { names: filtered, namesUnknown: true } : undefined;
  }
  if (command === "console") {
    const typed = [...(feeder && /^(?:echo|printf)$/u.test(basename(feeder.argv[0] ?? "")) ? feeder.argv.slice(1) : []),
      ...invocation.redirects.filter(({ operator }) => operator.endsWith("<<<")).map(({ target }) => target.value)];
    return { names: typed.flatMap((text) => text.match(IDENTIFIER) ?? []), namesUnknown: typed.length === 0 };
  }
  return filters.length > 0 && ((command === "show" && isJson) || (command === "state" && rest[0] === "pull")) ? { names: filtered, namesUnknown: false } : undefined;
}

const MAX_CONFIGURATION_FILES = 200;
const MAX_CONFIGURATION_BYTES = 512 * 1024;
const DECLARED = /^(?:output|variable)\s+"([\w-]+)"\s*\{([\s\S]*?)^\}/gmu;

async function declaredNames(folders: readonly string[]): Promise<ReadonlyMap<string, boolean>> {
  const declared = new Map<string, boolean>();
  for (const folder of folders) {
    const names = (await readdir(folder).catch((): string[] => [])).filter((name) => /\.(?:tf|tofu)$/u.test(name)).slice(0, MAX_CONFIGURATION_FILES);
    for (const file of names.map((name) => join(folder, name))) {
      const size = await stat(file).then((found) => found.size, () => Infinity);
      const text = size > MAX_CONFIGURATION_BYTES ? "" : await readFile(file, "utf8").catch(() => "");
      for (const [, name = "", body = ""] of text.matchAll(DECLARED)) declared.set(name, declared.get(name) === true || /^[^\S\r\n\u2028\u2029]*sensitive\s*=\s*true\b/mu.test(body));
    }
  }
  return declared;
}

// Terraform prints a problem with its own frame, or as a line that begins with one of these words.
const MESSAGE = /^[^\S\r\n\u2028\u2029]*(?:[╷│╵]|Error\b|Warning\b|No\b)/mu;

export async function bareOutputValues(text: string, { names, folders, namesUnknown, alone }: BareOutput, options: TerraformStateOptions): Promise<readonly HiddenValue[]> {
  const declared = await declaredNames(folders);
  const marked = [...declared].filter(([, sensitive]) => sensitive).map(([name]) => name);
  const isSecret = (name: string): boolean => name === "nonsensitive" || options.declared?.has(name) === true || (declared.get(name) ?? isSecretEnvName(name));
  const name = names.find(isSecret) ?? (namesUnknown && !names.some((other) => declared.has(other)) ? marked[0] : undefined);
  if (name === undefined) return [];
  const values = collectStateValues(options);
  const whole = text.trim();
  const document = parsed(whole);
  if (alone && document !== undefined) values.addMarked(name, document);
  if (alone && declared.get(name) && !MESSAGE.test(whole)) values.addMarked(name, whole);
  for (const line of whole.split("\n")) {
    const value = unquoted(/^(?:.*=\s*)?("(?:\\.|[^"\\])*"),?$/u.exec(line.trim())?.[1] ?? line.trim().replace(/,$/u, ""));
    if (!/\s/u.test(value) && !declared.has(value) && (alone || isRandomKey(value))) values.addMarked(name, value);
  }
  return values.found();
}

function unquoted(text: string): string {
  if (!text.startsWith('"')) return text;
  try {
    return String(JSON.parse(text));
  } catch {
    return text.replace(/^"|"$/gu, "");
  }
}
