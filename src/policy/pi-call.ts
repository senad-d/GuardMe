export const PI_VALUE_OPTIONS: ReadonlySet<string> = new Set([
  "--provider", "--model", "--api-key", "--system-prompt", "--append-system-prompt", "--mode", "--session", "--session-id", "--fork", "--session-dir",
  "--agent-dir", "--name", "-n", "--models", "--tools", "-t", "--exclude-tools", "-xt", "--thinking", "--extension", "-e", "--skill",
  "--prompt-template", "--theme", "--use-theme", "--tui-mode", "--export",
]);

export const isPi = (name: string): boolean => /^(?:pi|pi-coding-agent(?:@.*)?)$/u.test(name);

const DOWNLOADED_SOURCE = /^\s*(?:npm|git|github|https?|ssh):/u;

export function localExtensions(args: readonly string[]): readonly string[] {
  const sources: string[] = [];
  for (let index = 0; index < args.length && args[index] !== "--"; index += 1) {
    const name = args[index] ?? "";
    if (!PI_VALUE_OPTIONS.has(name)) continue;
    index += 1;
    if (name === "-e" || name === "--extension") sources.push(args[index] ?? "");
  }
  return sources.filter((source) => source !== "" && !/[$`]|^builtin:/u.test(source) && !DOWNLOADED_SOURCE.test(source));
}
