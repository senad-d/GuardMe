import { isNullOutputSink, type ExecutableCommandSegment } from "./commands.ts";
import { redirectEffect, type Redirect } from "./shell-words.ts";

export type ProjectPathResolver = (rawPath: string) => string | undefined;

const OUTPUT_COMMANDS: ReadonlySet<string> = new Set(["echo", "printf"]);
const TEST_COMMANDS: ReadonlySet<string> = new Set(["test", "[", "[["]);
const SHELL_WRAPPERS: ReadonlySet<string> = new Set(["sh", "bash", "zsh"]);
const UNRESOLVED_PATH = /[$`~*?[\]{}]/u;

export function isHarmlessShellSegment(segment: ExecutableCommandSegment, resolveProjectPath: ProjectPathResolver, allowProjectOutput = false): boolean {
  if (segment.hardDenied || segment.dangerous || segment.requiresUserDecision || segment.credentialAccess) {
    return false;
  }
  if (!segment.directExecutable || segment.invocation.redirects.some((redirect) => !isHarmlessRedirect(redirect, resolveProjectPath, allowProjectOutput))) return false;
  const [name = "", ...args] = segment.argv;
  if (name === "set") {
    return args.length > 0;
  }
  if (OUTPUT_COMMANDS.has(name)) {
    return true;
  }
  if (TEST_COMMANDS.has(name)) {
    return segment.targetPaths.every((path) => isProjectPath(path, resolveProjectPath));
  }
  if (name === "cd") {
    return isProjectDirectoryChange(args, resolveProjectPath);
  }
  return isProjectScriptRun(name, args, resolveProjectPath);
}

function isHarmlessRedirect(redirect: Redirect, resolveProjectPath: ProjectPathResolver, allowProjectOutput: boolean): boolean {
  const effect = redirectEffect(redirect);
  if ("error" in effect || effect.fd === 0 || !redirect.operator.includes(">")) return false;
  if (effect.kind === "file") {
    return effect.write && !effect.read && !redirect.target.dynamic &&
      (isNullOutputSink(redirect.target.value) || (allowProjectOutput && isProjectPath(redirect.target.value, resolveProjectPath)));
  }
  return effect.kind === "copy" || effect.kind === "close" || (effect.kind === "move" && effect.from !== 0);
}

function isProjectDirectoryChange(args: readonly string[], resolveProjectPath: ProjectPathResolver): boolean {
  const [target] = args;
  return args.length === 1 && target !== undefined && !target.startsWith("-") && isProjectPath(target, resolveProjectPath);
}

function isProjectScriptRun(name: string, args: readonly string[], resolveProjectPath: ProjectPathResolver): boolean {
  const viaShell = SHELL_WRAPPERS.has(name);
  const scriptPath = viaShell ? args[0] : name;
  if (!scriptPath || scriptPath.startsWith("-")) {
    return false;
  }
  if (!viaShell && !scriptPath.includes("/")) {
    return false;
  }
  return isProjectPath(scriptPath, resolveProjectPath) && resolveProjectPath(scriptPath) !== ".";
}

function isProjectPath(rawPath: string, resolveProjectPath: ProjectPathResolver): boolean {
  if (rawPath === "" || UNRESOLVED_PATH.test(rawPath)) {
    return false;
  }
  const relativePath = resolveProjectPath(rawPath);
  return relativePath !== undefined && relativePath !== ".git" && !relativePath.startsWith(".git/");
}
