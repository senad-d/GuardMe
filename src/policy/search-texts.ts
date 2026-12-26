import { commandArguments } from "./global-options.ts";
import { splitGrepArgs } from "./grep-args.ts";
import type { ShellWord } from "./shell-words.ts";

const SEARCHERS: ReadonlySet<string> = new Set(["egrep", "fgrep", "ggrep", "grep", "rg"]);
const HISTORY_COMMANDS: ReadonlySet<string> = new Set(["diff", "log", "reflog", "rev-list", "shortlog", "show"]);
const HISTORY_TEXT_OPTIONS: ReadonlySet<string> = new Set(["-S", "-G", "--grep", "--author", "--committer"]);

const MESSAGE_COMMANDS: ReadonlySet<string> = new Set(["commit", "merge", "notes", "stash", "tag"]);
const GH_TEXT_OPTIONS = /^(?:-[btn]|--(?:body|notes|title))$/u;
const TEST_RUNNERS: ReadonlySet<string> = new Set(["bun", "jest", "mocha", "node", "npm", "playwright", "pnpm", "pytest", "vitest", "yarn"]);
const TEST_NAME_OPTIONS = /^(?:-[gkt]|--(?:grep|test-name-pattern|testNamePattern))$/u;

export function searchTexts(commandName: string, words: readonly ShellWord[]): ReadonlySet<ShellWord> {
  const args = words.slice(1);
  if (commandName === "gh") return optionTexts(args, GH_TEXT_OPTIONS);
  if (TEST_RUNNERS.has(commandName)) return optionTexts(args, TEST_NAME_OPTIONS);
  if (SEARCHERS.has(commandName)) return patternsOf(args, commandName === "rg");
  if (commandName !== "git") return new Set();
  const [subcommand = "", ...rest] = commandArguments("git", args.map(({ value }) => value));
  const own = args.slice(args.length - rest.length);
  if (subcommand === "grep") return patternsOf(own, false);
  if (MESSAGE_COMMANDS.has(subcommand)) return optionTexts(own, /^(?:-[a-zA-Z]*m|--message)$/u);
  if (!HISTORY_COMMANDS.has(subcommand)) return new Set();
  return new Set(own.filter(({ value }, index) => /^(?:-[SG].|--(?:grep|author|committer)=)/u.test(value) || HISTORY_TEXT_OPTIONS.has(own[index - 1]?.value ?? "")));
}

function optionTexts(args: readonly ShellWord[], options: RegExp): ReadonlySet<ShellWord> {
  return new Set(args.filter(({ value }, index) => {
    const before = args[index - 1]?.value ?? "";
    return options.test(before) || (value.startsWith("--") && options.test(value.split("=", 1)[0] ?? "") && value.includes("="));
  }));
}

function patternsOf(args: readonly ShellWord[], isRg: boolean): ReadonlySet<ShellWord> {
  const { nonPathIndexes } = splitGrepArgs(args.map(({ value }) => value), isRg);
  return new Set(args.filter((_word, index) => nonPathIndexes.has(index)));
}
