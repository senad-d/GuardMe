import type { PolicyAction } from "./action.ts";
import type { ExecutableCommandSegment } from "./commands.ts";
import { prepareShellHeredocs, type HeredocInput } from "./heredocs.ts";
import type { ShellWord } from "./shell-words.ts";

export interface FileWrite {
  readonly segmentId: number;
  readonly rawPath: string;
  readonly text?: string;
  readonly fetched?: true;
}

export interface FileWrites {
  readonly writes: readonly FileWrite[];
  readonly seen: ReadonlySet<string>;
}

const KEEPS_CONTENT: ReadonlySet<string> = new Set(["chmod", "chown", "chgrp", "touch"]);
const CHANGES_CONTENT: ReadonlySet<PolicyAction> = new Set<PolicyAction>(["write", "edit", "rename", "move"]);
const FETCHES: ReadonlySet<string> = new Set(["curl", "wget"]);
const OUTPUT_OPERATOR = /^1?(?:>|>>|>\|)$/u;

export function changesContent(action: PolicyAction | undefined): boolean {
  return action !== undefined && CHANGES_CONTENT.has(action);
}

export function fileWrites(command: string, segments: readonly ExecutableCommandSegment[]): FileWrites {
  const documents: HeredocInput[] = [];
  prepareShellHeredocs(command, (document) => documents.push(document));
  const writes: FileWrite[] = [];
  const seen = new Set<string>();
  for (const { segmentId, commandName = "", classification, invocation } of segments) {
    const outputs = new Set(invocation.redirects.filter(({ operator }) => OUTPUT_OPERATOR.test(operator)).map(({ target }) => target.value));
    const text = writtenText(commandName, invocation.words, documents.find(({ markerStart }) => invocation.redirects.some(({ target }) => target.start === markerStart)));
    for (const { rawPath, action } of classification.pathAccesses) {
      if (!changesContent(action)) continue;
      seen.add(rawPath);
      if (KEEPS_CONTENT.has(commandName)) continue;
      writes.push(fileWrite(segmentId, commandName, rawPath, outputs.has(rawPath) ? text : undefined));
    }
  }
  return { writes, seen };
}

function fileWrite(segmentId: number, commandName: string, rawPath: string, text: string | undefined): FileWrite {
  return { segmentId, rawPath, ...(FETCHES.has(commandName) ? { fetched: true } : {}), ...(text === undefined ? {} : { text }) };
}

function writtenText(commandName: string, words: readonly ShellWord[], document: HeredocInput | undefined): string | undefined {
  const operands = words.filter(({ role }) => role === "word").slice(1);
  if (commandName === "cat" && operands.every(({ value }) => value === "-")) return document?.text;
  if (operands.some(({ dynamic }) => dynamic)) return undefined;
  const values = operands.map(({ value }) => value);
  if (commandName === "echo") return values.slice(values.findIndex((value) => !/^-[neE]+$/u.test(value))).join(" ").replaceAll(String.raw`\n`, "\n");
  return commandName === "printf" ? printed(values) : undefined;
}

function printed([format = "", ...values]: readonly string[]): string | undefined {
  const specifiers = format.match(/%./gu) ?? [];
  if (specifiers.some((specifier) => !/%[%bdqs]/u.test(specifier))) return undefined;
  const rest = [...values];
  let text = "";
  do {
    text += format.replaceAll(String.raw`\n`, "\n").replace(/%[%bdqs]/gu, (specifier) => (specifier === "%%" ? "%" : rest.shift() ?? ""));
  } while (rest.length > 0 && specifiers.some((specifier) => specifier !== "%%"));
  return text;
}
