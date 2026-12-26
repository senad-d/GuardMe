import { commandArguments } from "./global-options.ts";

const TEXT_FILTERS: ReadonlySet<string> = new Set([
  "cat", "column", "cut", "egrep", "fgrep", "fold", "grep", "head", "jq", "less", "more", "nl", "paste", "rev", "rg", "sort", "tac", "tail", "tee", "tr", "uniq", "wc",
]);
const TAKES_NAMES: ReadonlySet<string> = new Set([".", "bash", "eval", "mapfile", "parallel", "read", "readarray", "sh", "source", "xargs", "zsh"]);
const PRINTS_TEXT: ReadonlySet<string> = new Set(["echo", "printf"]);
const LISTS_NAMES: ReadonlySet<string> = new Set(["check-ignore", "ls-files", "status"]);
const NAME_TESTS: ReadonlySet<string> = new Set(["-name", "-iname", "-path", "-ipath", "-wholename", "-iwholename"]);
const FIND_USES_FILES = /^-(?:exec|execdir|ok|okdir|delete|fprint0?|fprintf|fls|files0-from)$/u;
const IGNORE_FILE = /(?:^|\/)\.\w+ignore$/u;
const NAMES_ONLY_FILE = /(?:ignore|\.md|\.txt)$/iu;

export function handsNamesOn(name: string, piped: boolean): boolean {
  return TAKES_NAMES.has(name) || (piped && !TEXT_FILTERS.has(name));
}

interface FindNames {
  readonly wanted: readonly number[];
  readonly leftOut: readonly number[];
}

export function findNames(args: readonly string[]): FindNames {
  const wanted: number[] = [];
  const leftOut: number[] = [];
  const groups: boolean[] = [];
  let negated = false;
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "!" || arg === "-not") {
      negated = !negated;
      continue;
    }
    if (arg === "(") groups.push(negated);
    else if (arg === ")") groups.pop();
    else if (NAME_TESTS.has(arg)) {
      index += 1;
      const isPruned = args[index + 1] === "-prune";
      (negated !== groups.includes(true) || isPruned ? leftOut : wanted).push(index);
    }
    negated = false;
  }
  return { wanted, leftOut };
}

export function findOnlyLists(args: readonly string[]): boolean {
  return !args.some((arg) => FIND_USES_FILES.test(arg));
}

export function namesOnly(commandName: string, args: readonly string[], namesStay: boolean): ReadonlySet<string> {
  const kept = new Set(withoutNameWords(commandName, args, namesStay && !PRINTS_TEXT.has(commandName), []));
  const wanted = commandName === "find" && namesStay && findOnlyLists(args) ? findNames(args).wanted.map((index) => args[index] ?? "") : [];
  return new Set([...args.filter((arg) => !kept.has(arg)), ...wanted.filter((arg) => args.filter((other) => other === arg).length === 1)]);
}

export function withoutNameWords(commandName: string | undefined, args: readonly string[], namesStay: boolean, writes: readonly string[]): readonly string[] {
  if (commandName === "find") {
    const { leftOut } = findNames(args);
    return args.filter((_arg, index) => !leftOut.includes(index));
  }
  if (commandName === "ls") return args.filter((arg, index) => !arg.startsWith("--hide=") && args[index - 1] !== "--hide" && args[index - 1] !== "-I");
  if (commandName !== undefined && PRINTS_TEXT.has(commandName) && writes.length > 0 && writes.every((path) => IGNORE_FILE.test(path))) return [];
  if (!namesStay) return args;
  if (commandName !== undefined && PRINTS_TEXT.has(commandName)) return writes.every((path) => NAMES_ONLY_FILE.test(path)) ? [] : args;
  if (commandName === "git") return LISTS_NAMES.has(commandArguments("git", args)[0] ?? "") ? [] : args;
  if (commandName === "rg" && args.includes("--files")) return args.filter((arg, index) => !/^(?:-g.|--i?glob)/u.test(arg) && !/^(?:-g|--i?glob)$/u.test(args[index - 1] ?? ""));
  return args;
}
