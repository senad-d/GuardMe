import { COMPOSE_VALUE_OPTIONS, DOCKER_VALUE_OPTIONS } from "./capabilities.ts";
import { GIT_GLOBAL_VALUE_OPTIONS } from "./utility-access.ts";

const TERRAGRUNT_NAMES = ["working-dir", "config", "source", "download-dir", "iam-role", "log-level", "parallelism", "queue-include-dir", "queue-exclude-dir"];

// The options of each tool that take the next word as their value. Every other option stands alone.
const VALUE_OPTIONS: ReadonlyMap<string, ReadonlySet<string>> = new Map([
  ["git", GIT_GLOBAL_VALUE_OPTIONS],
  ["gh", new Set(["-R", "--repo", "--hostname"])],
  ["npm", new Set(["-C", "--prefix", "-w", "--workspace", "--userconfig", "--globalconfig", "--registry", "--cache", "--loglevel", "--tag", "--access", "--otp", "--scope"])],
  ["pnpm", new Set(["-C", "--dir", "-F", "--filter", "--filter-prod", "--registry", "--loglevel", "--reporter", "--store-dir", "--workspace-concurrency", "--tag", "--access", "--otp"])],
  ["yarn", new Set(["--cwd", "--registry", "--cache-folder", "--modules-folder", "--use-yarnrc", "--tag", "--access", "--otp"])],
  ["bun", new Set(["--cwd", "-c", "--config", "--registry", "--tag", "--access", "--otp"])],
  ["cargo", new Set(["-C", "--config", "--color", "-Z"])],
  ["gem", new Set(["--config-file"])],
  ["twine", new Set<string>()],
  ["helm", new Set([
    "-n", "--namespace", "--kube-context", "--kubeconfig", "--kube-apiserver", "--kube-token", "--kube-ca-file", "--kube-as-user", "--kube-as-group", "--kube-tls-server-name",
    "--registry-config", "--repository-cache", "--repository-config", "--burst-limit", "--qps",
  ])],
  ["docker", DOCKER_VALUE_OPTIONS],
  ["docker compose", COMPOSE_VALUE_OPTIONS],
  ["terraform", new Set<string>()],
  ["tofu", new Set<string>()],
  ["terragrunt", new Set(TERRAGRUNT_NAMES.flatMap((name) => [`--${name}`, `--terragrunt-${name}`]))],
]);
const TWO_WORD_TOOLS: ReadonlySet<string> = new Set(["gh", "npm", "docker", "terragrunt"]);

export function commandArguments(tool: string, args: readonly string[]): readonly string[] {
  const valueOptions = VALUE_OPTIONS.get(tool);
  if (!valueOptions) return args;
  let at = tool === "cargo" && args[0]?.startsWith("+") ? 1 : 0;
  while (args[at]?.startsWith("-")) at += valueOptions.has(args[at] ?? "") ? 2 : 1;
  return args.slice(at);
}

export function ruleSpellings(tool: string, args: readonly string[]): readonly (readonly string[])[] {
  if (!VALUE_OPTIONS.has(tool)) return [];
  const spellings: (readonly string[])[] = [];
  const words = commandArguments(tool, args);
  if (words.length < args.length) spellings.push(words);
  const [group, ...rest] = words;
  if (group === undefined || !TWO_WORD_TOOLS.has(tool)) return spellings;
  const action = commandArguments(group === "compose" ? "docker compose" : tool, rest);
  if (action.length < rest.length) spellings.push([group, ...action]);
  if (tool === "terragrunt" && group === "run") spellings.push(action);
  if (tool === "terragrunt" && group === "stack" && action[0] === "run") spellings.push(commandArguments(tool, action.slice(1)));
  return spellings;
}

const PUSH_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-o", "--push-option", "--receive-pack", "--exec", "--repo"]);

export function overwritingPush(args: readonly string[]): string | undefined {
  const [command, ...rest] = commandArguments("git", args);
  if (command !== "push") return undefined;
  const operands: string[] = [];
  let flags = "";
  for (let index = 0; index < rest.length; index += 1) {
    const word = rest[index] ?? "";
    if (!word.startsWith("-")) operands.push(word);
    else if (!word.startsWith("--")) {
      // Everything after -o is an attached push-option value, not more flags.
      const optionAt = word.indexOf("o", 1);
      flags += word.slice(1, optionAt === -1 ? undefined : optionAt);
    }
    if (PUSH_VALUE_OPTIONS.has(word) || /^-[A-Za-z]+o$/u.test(word)) index += 1;
  }
  if (flags.includes("n") || rest.includes("--dry-run")) return undefined;
  if (flags.includes("d") || rest.includes("--prune")) return "Deletes a branch or tag on the remote. A run with '--dry-run' deletes nothing.";
  if (flags.includes("f") || operands.slice(1).some((ref) => ref.startsWith("+"))) return "Force push rewrites remote history and can discard other people's commits. A run with '--dry-run' pushes nothing.";
  return undefined;
}
