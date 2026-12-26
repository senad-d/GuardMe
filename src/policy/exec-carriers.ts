import { readAwkPrograms } from "./awk-program.ts";

const PROGRAM_VARIABLES: ReadonlySet<string> = new Set([
  "EDITOR", "VISUAL", "PAGER", "MANPAGER", "GIT_EDITOR", "GIT_PAGER", "GIT_SEQUENCE_EDITOR", "GIT_EXTERNAL_DIFF", "GIT_SSH_COMMAND", "GIT_SSH", "GIT_ASKPASS", "SSH_ASKPASS",
  "GIT_PROXY_COMMAND", "KUBE_EDITOR", "RSYNC_RSH", "LESSOPEN", "LESSCLOSE", "NPM_CONFIG_SCRIPT_SHELL", "BAT_PAGER",
]);
const GIT_PROGRAM_KEY = new RegExp([
  String.raw`^(?:core\.(?:pager|editor|sshcommand|fsmonitor|askpass|alternaterefscommand|gitproxy)|sequence\.editor|diff\.external|gpg(?:\.\w+)?\.program|pager\.[\w-]+`,
  String.raw`(?:difftool|mergetool|browser|man)\.[\w-]+\.(?:cmd|path)|filter\.[\w-]+\.(?:clean|smudge|process)|uploadpack\.packobjectshook`,
  String.raw`diff\.[\w-]+\.(?:textconv|command)|merge\.[\w-]+\.driver|interactive\.difffilter|trailer\.[\w-]+\.(?:command|cmd)|tar\.[\w.-]+\.command`,
  String.raw`remote\.[\w./-]+\.(?:uploadpack|receivepack)|sendemail\.sendmailcmd)$`,
].join("|"), "u");
const GIT_GLOBAL_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-C", "--git-dir", "--work-tree", "--namespace", "--exec-path", "--super-prefix", "--config-env"]);

const ASSIGNING_BUILTINS: ReadonlySet<string> = new Set(["export", "declare", "typeset", "local", "readonly"]);

type Carrier = (args: readonly string[], spelled: readonly string[]) => readonly string[];

export function carriedCommands(argv: readonly string[], prefix: readonly string[] = [], spelled: readonly string[] = argv.map(spellArgument)): readonly string[] {
  const [name = "", ...args] = argv;
  const program = name.slice(name.lastIndexOf("/") + 1).toLowerCase();
  const assigned = [...prefix, ...(ASSIGNING_BUILTINS.has(program) ? args : [])];
  return [...assigned.flatMap(assignedProgram), ...gitSettingsFromVariables(assigned), ...(CARRIERS[program]?.(args, spelled.slice(1)) ?? [])]
    .map((text) => text.trim()).filter((text) => text !== "");
}

const FD_RUNS: readonly string[] = ["-x", "--exec", "-X", "--exec-batch"];

const BARE_ARGUMENT = /^[\w@%+=:,./~-]+$/u;

export function spellArgument(value: string): string {
  if (BARE_ARGUMENT.test(value)) return value;
  const escaped = value.replaceAll("'", String.raw`'\''`);
  return `'${escaped}'`;
}

const programOptions = (long: readonly string[], short: readonly string[] = []): Carrier => (args) => optionValues(args, long, short);

const CARRIERS: Readonly<Record<string, Carrier>> = {
  git: gitCommands,
  awk: awkCommands,
  gawk: awkCommands,
  mawk: awkCommands,
  nawk: awkCommands,
  tar: (args) => optionValues(args, ["--to-command", "--use-compress-program", "--rsh-command", "--info-script", "--new-volume-script"], ["-I", "-F"])
    .concat(args.flatMap((arg) => /^--checkpoint-action=exec=(.+)$/su.exec(arg)?.[1] ?? [])),
  gtar: (args, spelled) => CARRIERS.tar?.(args, spelled) ?? [],
  bsdtar: (args, spelled) => CARRIERS.tar?.(args, spelled) ?? [],
  rsync: programOptions(["--rsh"], ["-e"]),
  zip: programOptions(["--unzip-command"], ["-TT"]),
  rg: programOptions(["--pre"]),
  sort: programOptions(["--compress-program"]),
  gsort: programOptions(["--compress-program"]),
  npm: programOptions(["--script-shell"]),
  pnpm: programOptions(["--script-shell"]),
  yarn: programOptions(["--script-shell"]),
  fd: untilSemicolon(FD_RUNS),
  fdfind: untilSemicolon(FD_RUNS),
  nodemon: programOptions(["--exec"], ["-x"]),
  bat: programOptions(["--pager"]),
  batcat: programOptions(["--pager"]),
  wget: programOptions(["--use-askpass"]),
  sqlite3: (args) => args.flatMap((arg) => databaseCommands(arg, /(?:^|[\n;])[^\S\n]*\.(?:shell|system)(?=\s)/gu, false)),
  psql: (args) => args.flatMap((arg) => [...arg.matchAll(/\\!\s*([^\n\\]+)/gu)].map((match) => match[1] ?? "")),
  mysql: (args) => args.flatMap((arg) => databaseCommands(arg, /(?:^|[;\n])[^\S\n]*(?:system(?=\s)|\\!)/giu, true)),
  mariadb: (args, spelled) => CARRIERS.mysql?.(args, spelled) ?? [],
  gh: ghAlias,
  make: (args) => args.flatMap((arg) => /^SHELL=(.+)$/su.exec(arg)?.[1] ?? []),
  gmake: (args, spelled) => CARRIERS.make?.(args, spelled) ?? [],
  tmux: tmuxCommands,
};

function databaseCommands(text: string, marker: RegExp, stopsAtSemicolon: boolean): readonly string[] {
  const commands: string[] = [];
  const spaces = /\s*/uy;
  const tail = stopsAtSemicolon ? /[^;\n]+/uy : /[^\n]+/uy;
  let end = 0;
  for (const match of text.matchAll(marker)) {
    if (match.index < end) continue;
    spaces.lastIndex = match.index + match[0].length;
    spaces.exec(text);
    tail.lastIndex = spaces.lastIndex;
    const command = tail.exec(text)?.[0];
    if (!command) continue;
    commands.push(command);
    end = tail.lastIndex;
  }
  return commands;
}

function untilSemicolon(options: readonly string[]): Carrier {
  return (args, spelled) => {
    const start = args.findIndex((arg) => options.includes(arg));
    if (start === -1) return [];
    const end = args.findIndex((arg, index) => index > start && arg === ";");
    return [spelled.slice(start + 1, end === -1 ? undefined : end).join(" ")];
  };
}

function ghAlias(args: readonly string[]): readonly string[] {
  const [group, verb, ...rest] = args;
  if (group !== "alias" || verb !== "set") return [];
  const expansion = rest.filter((arg) => !arg.startsWith("-"))[1] ?? "";
  if (rest.includes("--shell") || rest.includes("-s")) return [expansion];
  return expansion.startsWith("!") ? [expansion.slice(1)] : [];
}

function assignedProgram(word: string): readonly string[] {
  const match = /^([A-Za-z_]\w*)=([\s\S]+)$/u.exec(word);
  const name = (match?.[1] ?? "").toUpperCase();
  const value = match?.[2] ?? "";
  if (!PROGRAM_VARIABLES.has(name) || (name === "NPM_CONFIG_SCRIPT_SHELL" && match?.[1] !== "npm_config_script_shell")) return [];
  return [name.startsWith("LESS") ? value.replace(/^\|+-?/u, "") : value];
}

function gitSettingsFromVariables(words: readonly string[]): readonly string[] {
  const values = new Map(words.flatMap((word) => {
    const match = /^GIT_CONFIG_(KEY|VALUE)_(\d+)=([\s\S]*)$/u.exec(word);
    return match ? [[`${match[1]}${match[2]}`, match[3] ?? ""] as const] : [];
  }));
  return [...values].flatMap(([name, key]) => name.startsWith("KEY") ? gitSetting(key, values.get(`VALUE${name.slice(3)}`) ?? "") : []);
}

function optionValues(args: readonly string[], long: readonly string[], short: readonly string[]): string[] {
  const values: string[] = [];
  for (let index = 0; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    if (arg === "--") break;
    const attached = long.find((option) => arg.startsWith(`${option}=`));
    if (attached) values.push(arg.slice(attached.length + 1));
    else if (long.includes(arg) || short.includes(arg)) {
      values.push(args[index + 1] ?? "");
      index += 1;
    }
  }
  return values;
}

function gitSetting(key: string, value: string): readonly string[] {
  const lower = key.toLowerCase();
  if (lower.startsWith("alias.")) return [value.startsWith("!") ? value.slice(1) : `git ${value}`];
  if (/^credential(?:\..+)?\.helper$/u.test(lower)) return value.startsWith("!") && !/^!\s*(?:\S*\/)?gh\s+auth\s+git-credential\b/u.test(value) ? [value.slice(1)] : [];
  if (/^submodule\..+\.update$/u.test(lower)) return value.startsWith("!") ? [value.slice(1)] : [];
  if (lower === "sendemail.smtpserver") return value.includes("/") ? [value] : [];
  return GIT_PROGRAM_KEY.test(lower) ? [value] : [];
}

function gitCommandStart(args: readonly string[], found: string[]): number {
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    const option = args[start] ?? "";
    if (option === "-c") {
      const setting = args[start + 1] ?? "";
      const equals = setting.indexOf("=");
      if (equals > 0) found.push(...gitSetting(setting.slice(0, equals), setting.slice(equals + 1)));
      start += 2;
    } else {
      start += GIT_GLOBAL_VALUE_OPTIONS.has(option) ? 2 : 1;
    }
  }
  return start;
}

function gitCommands(args: readonly string[], spelled: readonly string[] = args.map(spellArgument)): readonly string[] {
  const found: string[] = [];
  const start = gitCommandStart(args, found);
  const [command = "", ...rest] = args.slice(start);
  const positional = rest.filter((arg) => !arg.startsWith("-"));
  found.push(...rest.flatMap((arg) => /^ext::(.+)$/su.exec(arg)?.[1] ?? []));
  switch (command) {
    case "config": {
      const [key = "", value] = positional[0] === "set" ? positional.slice(1) : positional;
      if (value !== undefined) found.push(...gitSetting(key, value));
      break;
    }
    case "rebase":
      found.push(...optionValues(rest, ["--exec"], ["-x"]), ...rest.flatMap((arg) => /^-x(.+)$/su.exec(arg)?.[1] ?? []));
      break;
    case "bisect":
      if (rest[0] === "run") found.push(spelled.slice(start + 2).join(" "));
      break;
    case "submodule": {
      const each = rest.indexOf("foreach");
      if (each >= 0) found.push(rest.slice(each + 1).filter((arg) => arg !== "--recursive" && arg !== "-q" && arg !== "--quiet").join(" "));
      break;
    }
    case "difftool":
    case "mergetool":
      found.push(...optionValues(rest, ["--extcmd"], ["-x"]));
      break;
    case "filter-branch":
      found.push(...optionValues(rest, ["--env-filter", "--tree-filter", "--index-filter", "--parent-filter", "--msg-filter", "--commit-filter", "--tag-name-filter"], []));
      break;
    case "grep":
      found.push(...optionValues(rest, ["--open-files-in-pager"], []), ...rest.flatMap((arg) => /^-O(.+)$/su.exec(arg)?.[1] ?? []));
      break;
    case "clone":
    case "fetch":
    case "pull":
    case "ls-remote":
      found.push(...optionValues(rest, ["--upload-pack"], ["-u"]));
      break;
    case "push":
      found.push(...optionValues(rest, ["--receive-pack", "--exec"], []));
      break;
    default:
      break;
  }
  return found;
}

function awkCommands(args: readonly string[]): readonly string[] {
  return readAwkPrograms(args).commands;
}

const TMUX_GLOBAL_VALUE_OPTIONS: ReadonlySet<string> = new Set(["-L", "-S", "-f", "-T"]);
export const TMUX_TERMINAL_COMMANDS: Readonly<Record<string, string>> = {
  "new-session": "cefFnstxy", new: "cefFnstxy", "new-window": "ceFnt", neww: "ceFnt", "split-window": "ceFlpt", splitw: "ceFlpt",
  "respawn-pane": "cet", respawnp: "cet", "respawn-window": "cet", respawnw: "cet", "display-popup": "bcdehsStTwxy", popup: "bcdehsStTwxy",
};
const TMUX_SHELL_COMMANDS: Readonly<Record<string, string>> = { "run-shell": "cdt", run: "cdt", "pipe-pane": "t", pipep: "t", "if-shell": "t", if: "t" };
const TMUX_KEY_COMMANDS: Readonly<Record<string, string>> = { "send-keys": "cNt", send: "cNt" };
const TMUX_NAMED_KEYS: ReadonlySet<string> = new Set(["Enter", "Escape", "Tab", "Space", "BSpace", "Up", "Down", "Left", "Right", "Home", "End", "PageUp", "PageDown", "PgUp", "PgDn", "IC", "DC", "NPage", "PPage"]);
export const isTmuxKeyName = (name: string): boolean => TMUX_NAMED_KEYS.has(name) || /^(?:(?:[CMS]-|KP).+|F\d+)$/u.test(name);

export interface TmuxArguments {
  readonly flags: ReadonlySet<string>;
  readonly options: ReadonlyMap<string, { readonly index: number; readonly offset: number }>;
  readonly operands: readonly number[];
}

export function tmuxArguments(args: readonly string[], valueLetters: string): TmuxArguments {
  const flags = new Set<string>();
  const options = new Map<string, { readonly index: number; readonly offset: number }>();
  const operandsFrom = (start: number): TmuxArguments => ({ flags, options, operands: args.slice(start).map((_arg, offset) => start + offset) });
  let index = 0;
  while (index < args.length) {
    const arg = args[index] ?? "";
    if (arg === "--") return operandsFrom(index + 1);
    if (!arg.startsWith("-") || arg === "-") break;
    const letters = Array.from(arg.slice(1));
    const value = letters.findIndex((letter) => valueLetters.includes(letter));
    letters.slice(0, value < 0 ? letters.length : value).forEach((letter) => flags.add(letter));
    const isLast = value === letters.length - 1;
    if (value >= 0) options.set(letters[value] ?? "", isLast ? { index: index + 1, offset: 0 } : { index, offset: value + 2 });
    index += isLast ? 2 : 1;
  }
  return operandsFrom(index);
}

export function tmuxWords(text: string): readonly string[] {
  return [...text.matchAll(/"((?:\\.|[^"\\])*)"|'([^']*)'|(\S+)/gu)].map(([, double, single, bare]) => double?.replace(/\\(.)/gu, "$1") ?? single ?? bare ?? "");
}

// tmux also ends a command at an argument whose last character is `;`, as in `tmux select-pane -t 1\; send-keys ls`.
export function tmuxCalls(args: readonly string[], start: number): readonly (readonly number[])[] {
  let current: number[] = [];
  const calls = [current];
  for (let index = start; index < args.length; index += 1) {
    const arg = args[index] ?? "";
    const isSeparator = arg === ";" || arg === String.raw`\;`;
    if (!isSeparator) current.push(index);
    if (isSeparator || (arg.endsWith(";") && !arg.endsWith(String.raw`\;`))) {
      current = [];
      calls.push(current);
    }
  }
  return calls;
}

export function tmuxCommandStart(args: readonly string[]): number {
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) start += TMUX_GLOBAL_VALUE_OPTIONS.has(args[start] ?? "") ? 2 : 1;
  return start;
}

function tmuxCommands(args: readonly string[], spelled: readonly string[] = args.map(spellArgument)): readonly string[] {
  const found: string[] = [];
  let start = 0;
  while (start < args.length && (args[start] ?? "").startsWith("-")) {
    const option = args[start] ?? "";
    if (option === "-c") return [args[start + 1] ?? ""];
    start += TMUX_GLOBAL_VALUE_OPTIONS.has(option) ? 2 : 1;
  }
  for (const [first, ...rest] of tmuxCalls(args, start)) {
    const command = first === undefined ? "" : args[first] ?? "";
    const valueLetters = new Map(Object.entries({ ...TMUX_TERMINAL_COMMANDS, ...TMUX_SHELL_COMMANDS, ...TMUX_KEY_COMMANDS })).get(command);
    if (valueLetters === undefined) continue;
    const operands = tmuxArguments(rest.map((index) => args[index] ?? ""), valueLetters).operands.map((offset) => rest[offset] ?? -1);
    const values = operands.map((index) => args[index] ?? "");
    found.push(...tmuxCommandTexts(command, values, () => operands.map((index) => spelled[index] ?? "").join(" ")));
  }
  return found;
}

function tmuxCommandTexts(command: string, values: readonly string[], spelled: () => string): readonly string[] {
  if (Object.hasOwn(TMUX_KEY_COMMANDS, command)) return [values.filter((word) => !isTmuxKeyName(word)).join(" ")];
  if (command === "if-shell" || command === "if") return [values[0] ?? "", ...values.slice(1).flatMap((nested) => tmuxCommands(tmuxWords(nested)))];
  return [values.length === 1 ? values[0] ?? "" : spelled()];
}
