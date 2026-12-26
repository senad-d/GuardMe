import { stdinBinding, type InvocationWords, type ShellWord } from "./shell-words.ts";

type ListWord = Pick<ShellWord, "value" | "dynamic"> & { readonly singleWord?: true };

export interface PipedCall {
  readonly piped: boolean;
  readonly effectiveWords: readonly ListWord[];
  readonly invocation: InvocationWords;
}

export interface PipedCalls {
  readonly projectionText: string;
  readonly segments: readonly PipedCall[];
  readonly definitions: { readonly names: ReadonlySet<string> };
}

const SORT_FLAGS = /^-[bdfhinrRuVz]+$/u;
export const LINE_FILTERS: ReadonlyMap<string, (args: readonly string[], nul: boolean) => boolean> = new Map([
  ["sort", (args, nul) => args.every((arg) => SORT_FLAGS.test(arg)) && args.some((arg) => arg.includes("z")) === nul],
  ["uniq", (args, nul) => args.length === 0 && !nul],
  ["head", (args, nul) => !nul && isLineCount(args)],
  ["tail", (args, nul) => !nul && isLineCount(args)],
  ["grep", isLineSelection],
  ["egrep", isLineSelection],
  ["fgrep", isLineSelection],
]);

function isLineCount(args: readonly string[]): boolean {
  return /^(?:-n [+-]?\d+|-n[+-]?\d+|-\d+|)$/u.test(args.join(" "));
}

// `grep -o` and `grep -n` change the text of a line, so the name that reaches `xargs` is no longer a name that `find` printed.
function isLineSelection(args: readonly string[], nul: boolean): boolean {
  const pattern = args.findIndex((arg) => !/^-[EFivwx]+$/u.test(arg));
  return !nul && pattern === args.length - 1 && !args[pattern]?.startsWith("-");
}

const ONLY_PIPE = /^(?:\s|\\\n)*\|(?:\s|\\\n)*$/u;

export function endOf({ words, redirects }: InvocationWords): number {
  return Math.max(...words.map(({ end }) => end), ...redirects.map(({ target }) => target.end));
}

const COUNT_OPTION = /^(?:-[clLmw]*|--(?:bytes|chars|lines|max-line-length|words|total=\w+)?)$/u;

// GNU `wc --files0-from=FILE` prints the text of FILE when it names no file.
export function onlyCounts([name, ...args]: readonly ShellWord[]): boolean {
  return name?.value === "wc" && args.every(({ value }) => !value.startsWith("-") || COUNT_OPTION.test(value));
}

export function readsPipe({ redirects }: InvocationWords): boolean {
  return stdinBinding(redirects).kind === "none";
}

export function takesFileNames({ projectionText, segments, definitions }: PipedCalls, index: number): boolean {
  const taker = segments[index];
  if (!taker?.piped || definitions.names.size > 0 || !readsPipe(taker.invocation) || taker.effectiveWords.some(({ value }) => /^(?:-a|--a)/u.test(value))) return false;
  for (let at = index - 1; at >= 0; at -= 1) {
    const { piped, effectiveWords, invocation } = segments[at]!;
    const [next] = segments[at + 1]!.invocation.words;
    if (!next || !ONLY_PIPE.test(projectionText.slice(endOf(invocation), next.start))) return false;
    if (effectiveWords.some(({ dynamic, singleWord }) => dynamic && !singleWord) || !readsPipe(invocation)) return false;
    const [name = "", ...args] = effectiveWords.map(({ value }) => value);
    if (!piped) return printsFileNames(name, args);
    if (!keepsNames(name, args)) return false;
  }
  return false;
}

function keepsNames(name: string, args: readonly string[]): boolean {
  const filter = LINE_FILTERS.get(name);
  return filter !== undefined && (filter(args, false) || filter(args, true));
}

function printsFileNames(name: string, args: readonly string[]): boolean {
  const has = (option: RegExp) => args.some((arg) => option.test(arg));
  switch (name) {
    case "find": return !has(/^-(?:printf|exec|ok|files0)/u);
    case "ls": return !has(/^--/u);
    case "git": return (args[0] === "ls-files" || (args[0] === "diff" && args.includes("--name-only"))) && !has(/^--(?:fo|l)/u);
    case "rg": return showsNamesOnly(args, /^(?:--files(?:-with(?:out-match|-matches))?|-[iFwsSuU0]*l[iFwsSuU0]*)$/u, /^-[iFwsSuU0]+$/u);
    case "grep": return showsNamesOnly(args, /^(?:--files-with(?:out-match|-matches)|-[EFGHIPRiqrsvwxz]*[lL][EFGHIPRiqrsvwxz]*)$/u, /^-[EFGHIPRiqrsvwxz]+$/u);
    default: return false;
  }
}

function showsNamesOnly(args: readonly string[], namesOnly: RegExp, flag: RegExp): boolean {
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index]!;
    if (namesOnly.test(arg)) return true;
    if (/^(?:-[gt]|--(?:glob|iglob|type))$/u.test(arg)) index += 1;
    else if (arg.startsWith("-") && !flag.test(arg) && !/^--[\w-]+=/u.test(arg)) return false;
  }
  return false;
}
